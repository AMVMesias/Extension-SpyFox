/*
 * SpyFox 2.0 · analyzer.js
 * ---------------------------------------------------------------
 * Motor heurístico puro (sin DOM, sin red, sin storage).
 * Funciona en content scripts, popup, service worker y Node.js.
 *
 * Evalúa:
 *  - Lista blanca (confiables) y lista negra (bloqueados)
 *  - Reply-To engañoso
 *  - Suplantación de marcas/bancos/plataformas populares y de la organización
 *  - Typosquatting (Levenshtein + sustitución de caracteres + subdominios)
 *  - Homógrafos IDN / Punycode (xn--)
 *  - Enlaces engañosos (desenvuelve Google /url y Outlook SafeLinks)
 *  - Acortadores, IPs directas, truco '@' en URL y TLDs de alto riesgo
 *  - HTTP sin cifrado en enlaces de login/verificación/pago
 *  - Adjuntos peligrosos (ejecutables, scripts, HTML smuggling, macros, doble extensión)
 *  - Urgencia/coerción, solicitud de credenciales/dinero, premios/extorsión
 *  - Detección de Prompt Injection contra analizadores de IA
 */
(function (global) {
  'use strict';

  const PUNTOS = {
    BLOQUEADO: 80,
    FORMULARIO_INCRUSTADO: 55,
    ADJUNTO_CRITICO: 50,
    SUPLANTACION_MARCA: 45,
    DOMINIO_PARECIDO: 45,
    ENLACE_LOGIN_EXTERNO: 45,
    HOSTING_O_FORM_ABUSO: 45,
    PROMPT_INJECTION: 45,
    NOMBRE_ORG: 40,
    PUNYCODE_HOMOGRAFO: 40,
    REPLY_TO_DISTINTO: 35,
    OFUSCACION_HTML: 35,
    SUBDOMINIO_TRAMPA: 35,
    BEC_MULTIPLE: 50,
    BEC_INGENIERIA_SOCIAL: 35,
    AUTENTICACION_FALLIDA: 35,
    CUENTA_COMPROMETIDA: 30,
    DOMINIO_RECIEN_CREADO: 40,
    DOMINIO_JOVEN: 20,
    ENVIO_BCC_ALERTA: 25,
    SIN_SPF_DMARC: 15,
    ENLACE_ENGANOSO: 30,
    CORREO_SOLO_IMAGEN: 30,
    ENLACE_OCULTO: 25,
    DOMINIO_ALEATORIO_DGA: 25,
    REDIRECCION_ABIERTA: 25,
    ADJUNTO_SOSPECHOSO: 25,
    DATOS_SENSIBLES: 25,
    PREMIO_O_EXTORSION: 25,
    URGENCIA: 15,
    HTTP_INSEGURO: 15,
    // Combinación con IA NVIDIA NIM
    IA_PHISHING_ALTA: 60,
    IA_PHISHING: 45,
    IA_SOSPECHOSO: 22,
    IA_DUDA: 10
  };

  const PUNTAJE_MAXIMO = 100;

  const UMBRALES = {
    relaxed:  { amarillo: 40, rojo: 70 },
    balanced: { amarillo: 30, rojo: 60 },
    strict:   { amarillo: 20, rojo: 45 }
  };

  const PROVEEDORES_GRATUITOS = [
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'msn.com', 'yahoo.com', 'yahoo.es', 'icloud.com', 'me.com', 'mac.com',
    'proton.me', 'protonmail.com', 'gmx.com', 'zoho.com', 'aol.com', 'mail.com'
  ];

  // Dominios oficiales de plataformas tecnológicas, desarrollo y servicios frecuentes
  // (No desactivan reglas técnicas de enlaces/adjuntos/Reply-To, pero evitan falsos positivos por palabras clave)
  const PLATAFORMAS_OFICIALES = [
    'github.com', 'gitlab.com', 'bitbucket.org', 'sonarcloud.io', 'sonarsource.com',
    'vercel.com', 'netlify.com', 'supabase.com', 'supabase.io', 'cloudflare.com',
    'render.com', 'railway.app', 'heroku.com', 'digitalocean.com', 'fly.io',
    'atlassian.com', 'atlassian.net', 'linear.app', 'notion.so', 'makenotion.com',
    'figma.com', 'slack.com', 'discord.com', 'discordapp.com', 'zoom.us',
    'stackoverflow.com', 'npmjs.com', 'pypi.org', 'docker.com', 'docker.io',
    'nvidia.com', 'openai.com', 'anthropic.com', 'huggingface.co', 'kaggle.com',
    'coursera.org', 'udemy.com', 'edx.org', 'duolingo.com', 'canva.com',
    'stripe.com', 'linkedin.com', 'spotify.com', 'steampowered.com', 'epicgames.com',
    'twitch.tv', 'redditmail.com', 'reddit.com', 'x.com', 'twitter.com',
    'uber.com', 'airbnb.com', 'booking.com', 'pedidosya.com', 'rappi.com',
    'postman.com', 'substack.com', 'medium.com', 'dev.to', 'jetbrains.com',
    'mongodb.com', 'sentry.io', 'datadoghq.com', 'twilio.com', 'auth0.com',
    'cursor.com', 'replit.com', 'hashicorp.com', 'hubspot.com', 'brevo.com',
    'mailchimp.com', 'beehiiv.com', 'convertkit.com', 'kit.com'
  ];

  // Dominios comunes de tracking/enlaces de newsletters (ESP legítimos)
  const ESP_TRACKERS = [
    'inflection.io', 'sendgrid.net', 'mailchimp.com', 'list-manage.com',
    'hubspotlinks.com', 'hs-email.com', 'hubspotemail.net', 'mandrillapp.com', 'customeriomail.com',
    'klclick.com', 'iterable.com', 'mailgun.org', 'postmarkapp.com',
    'awstrack.me', 'amazonses.com', 'brevo.com', 'sendinblue.com', 'substack.com', 'beehiiv.com',
    'rs6.net', 'constantcontact.com', 'exacttarget.com', 'pardot.com',
    'mailjet.com', 'mjt.lu', 'sparkpostmail.com', 'mktomail.com', 'embluemail.com', 'acemlna.com',
    'c.gle', 'goo.gle', 'g.co', 'aka.ms'
  ];

  // Patrones de notificaciones técnicas / desarrollo (PRs, commits, CI/CD, issues)
  const PATRON_DEV_NOTIF = /(\[[\w.-]+\/[\w.-]+\]|PR\s*#\d+|pull request|\b(?:feat|fix|chore|refactor|docs|test|ci|build)\s*\([^)]+\)\s*:|merge branch|workflow run|sonarcloud|dependabot)/i;

  // Marcas y bancos frecuentemente suplantados (global + Latinoamérica / Ecuador)
  const MARCAS_CONOCIDAS = [
    {
      nombre: 'Google',
      keywords: ['google', 'gmail', 'google drive', 'google workspace', 'google vids'],
      dominios: [
        'google.com', 'google.es', 'google.com.ec', 'google.com.mx', 'google.com.ar',
        'google.com.co', 'google.com.pe', 'google.com.br', 'google.cl', 'google.co.uk',
        'google.org', 'google.dev', 'google.ai', 'youtube.com', 'youtu.be',
        'gmail.com', 'googlemail.com', 'withgoogle.com', 'googleapis.com',
        'googleblog.com', 'googleusercontent.com', 'gstatic.com', 'googlevideo.com',
        'googlegroups.com', 'g.co', 'goo.gl', 'goo.gle', 'c.gle', 'vids.new', 'docs.new',
        'sheets.new', 'slides.new', 'android.com', 'chrome.com', 'chromium.org'
      ]
    },
    {
      nombre: 'Microsoft',
      keywords: ['microsoft', 'office 365', 'outlook', 'onedrive', 'microsoft 365'],
      dominios: [
        'microsoft.com', 'office.com', 'office365.com', 'live.com', 'outlook.com',
        'microsoftonline.com', 'cloud.microsoft', 'sharepoint.com', 'aka.ms', 'azure.com'
      ]
    },
    { nombre: 'Apple', keywords: ['apple', 'icloud', 'apple id', 'app store'], dominios: ['apple.com', 'icloud.com'] },
    { nombre: 'PayPal', keywords: ['paypal'], dominios: ['paypal.com', 'paypal.es', 'paypal.me'] },
    { nombre: 'Netflix', keywords: ['netflix'], dominios: ['netflix.com'] },
    { nombre: 'Amazon', keywords: ['amazon', 'amazon prime', 'amazon web services'], dominios: ['amazon.com', 'amazon.es', 'amazon.com.mx', 'amazonaws.com'] },
    { nombre: 'Meta / WhatsApp / Instagram', keywords: ['whatsapp', 'instagram', 'facebook', 'meta support'], dominios: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com'] },
    { nombre: 'DHL / Correos / Paquetería', keywords: ['dhl', 'fedex', 'ups express', 'ups envio', 'ups delivery', 'servientrega'], dominios: ['dhl.com', 'fedex.com', 'ups.com', 'servientrega.com', 'servientrega.com.ec'] },
    { nombre: 'Banco Pichincha', keywords: ['banco pichincha', 'deuna'], dominios: ['pichincha.com', 'bancopichincha.com', 'deuna.app'] },
    { nombre: 'Banco Guayaquil', keywords: ['banco guayaquil'], dominios: ['bancoguayaquil.com'] },
    { nombre: 'Produbanco', keywords: ['produbanco'], dominios: ['produbanco.com', 'produbanco.com.ec'] },
    { nombre: 'Banco del Pacífico', keywords: ['banco del pacifico', 'bancodelpacifico'], dominios: ['bancodelpacifico.com', 'pacifico.fin.ec'] },
    { nombre: 'SRI / IESS / BIESS', keywords: ['servicio de rentas internas', 'sri ecuador', 'sri en linea', 'iess', 'biess'], dominios: ['sri.gob.ec', 'iess.gob.ec', 'biess.fin.ec'] },
    { nombre: 'Mercado Libre / Mercado Pago', keywords: ['mercado libre', 'mercadolibre', 'mercado pago', 'mercadopago'], dominios: ['mercadolibre.com', 'mercadolibre.com.ec', 'mercadolibre.com.mx', 'mercadolibre.com.ar', 'mercadopago.com'] },
    { nombre: 'BBVA / Santander', keywords: ['bbva', 'santander'], dominios: ['bbva.com', 'bbva.es', 'bbva.mx', 'santander.com', 'santander.es'] }
  ];

  const PALABRAS_INSTITUCIONALES = [
    'universidad', 'docente', 'profesor', 'profesora', 'ing', 'ingeniero', 'ingeniera',
    'dr', 'dra', 'doctor', 'doctora', 'msc', 'mgs', 'phd', 'sistemas', 'tic', 'tics',
    'soporte', 'helpdesk', 'mesa de ayuda', 'secretaria', 'bienestar', 'rectorado',
    'vicerrectorado', 'admisiones', 'tesoreria', 'rrhh', 'recursos humanos', 'nomina',
    'gerencia', 'administracion', 'seguridad informatica', 'ti'
  ];

  const FRASES_URGENCIA = [
    'urgente', 'urgencia', 'inmediatamente', 'de inmediato',
    'último aviso', 'perderás', 'perderá',
    'será suspendida', 'será suspendido', 'será bloqueada', 'será bloqueado',
    'ha sido bloqueada', 'ha sido bloqueado', 'ha sido suspendida', 'ha sido suspendido',
    'bloqueado temporalmente', 'bloqueada temporalmente', 'suspendido temporalmente', 'suspendida temporalmente',
    'cuenta suspendida', 'cuenta bloqueada', 'buzón bloqueado', 'acceso restringido',
    '24 horas', '48 horas', 'hoy mismo', 'acción requerida', 'acción inmediata',
    'evitar el cierre', 'vence hoy', 'urgent', 'immediately', 'account suspended',
    'account locked', 'temporarily blocked', 'temporarily suspended',
    'has been locked', 'has been suspended', 'action required', 'final notice', 'verify now'
  ];

  const FRASES_SENSIBLES = [
    'usuario y contraseña', 'contraseña', 'clave de acceso', 'tu clave', 'su clave',
    'código de verificación', 'código otp', 'pin de seguridad', 'token de seguridad',
    'vuelva a iniciar sesión', 'vuelve a iniciar sesión', 'inicie sesión nuevamente',
    'restablecer el acceso', 'recuperar el acceso', 'desbloquear su cuenta', 'desbloquear tu cuenta',
    'acceso a su buzón', 'acceso a tu buzón', 'verificar su cuenta', 'verificar tu cuenta',
    'reactivar su cuenta', 'reactivar tu cuenta',
    'pago pendiente', 'pago inmediato', 'realice el pago', 'realizar el pago',
    'realice la transferencia', 'confirmar tu transferencia', 'comprobante de transferencia',
    'comprobante pendiente de pago', 'realizar depósito', 'realice el depósito',
    'datos bancarios', 'número de cuenta', 'cvv',
    'tarjeta de crédito', 'tarjeta de débito', 'actualizar datos bancarios',
    'confirmar identidad', 'password', 'verify your account', 'sign in again',
    'restore access', 'unlock your account', 'credit card', 'bank details'
  ];

  // Frases que afirman bloqueo de cuenta/buzón o exigen re-autenticación (base de ataques a cuentas comprometidas)
  const FRASES_ACCESO_CUENTA = [
    'cuenta bloqueada', 'ha sido bloqueada', 'ha sido bloqueado', 'bloqueado temporalmente',
    'bloqueada temporalmente', 'cuenta suspendida', 'ha sido suspendida', 'ha sido suspendido',
    'suspendido temporalmente', 'suspendida temporalmente', 'acceso restringido',
    'buzón bloqueado', 'acceso a su buzón', 'acceso a tu buzón', 'restablecer el acceso',
    'recuperar el acceso', 'vuelva a iniciar sesión', 'vuelve a iniciar sesión',
    'inicie sesión nuevamente', 'desbloquear su cuenta', 'desbloquear tu cuenta',
    'reactivar su cuenta', 'reactivar tu cuenta', 'verificar su cuenta', 'verificar tu cuenta',
    'cuota de buzón', 'buzón lleno', 'caducará su contraseña', 'expirará su contraseña',
    'account locked', 'account suspended', 'temporarily blocked', 'temporarily suspended',
    'mailbox full', 'restore access', 'sign in again', 'unlock your account', 'verify your account'
  ];

  // Sitios de formularios gratuitos y hosting libre abusados en ataques LOTS (Living Off Trusted Sites)
  const SITIOS_HOSTING_LIBRE = [
    'forms.office.com', 'forms.gle', 'jotform.com', 'typeform.com', 'surveymonkey.com',
    'tally.so', 'cognitoforms.com', 'wufoo.com', '123formbuilder.com', 'formstack.com',
    'sites.google.com', 'weebly.com', 'wixsite.com', 'blogspot.com', 'wordpress.com',
    'webnode.es', 'webnode.com', 'webnode.page', 'jimdofree.com', 'carrd.co', 'canva.site',
    'notion.site', 'sway.office.com', 'sway.cloud.microsoft', 'firebaseapp.com', 'web.app',
    'pages.dev', 'netlify.app', 'vercel.app', 'github.io', 'glitch.me', 'replit.app',
    'ngrok-free.app', 'ngrok.io', 'trycloudflare.com', 'duckdns.org', '000webhostapp.com',
    'infinityfreeapp.com', 'rf.gd', 'myportfolio.com', 'godaddysites.com', 'strikingly.com',
    'yolasite.com', 'webflow.io', 'framer.website', 'bitrix24.site'
  ];

  // Proveedores legítimos de SSO/identidad (no cuentan como "enlace de login externo sospechoso")
  const PROVEEDORES_SSO_OFICIALES = [
    'login.microsoftonline.com', 'login.live.com', 'account.microsoft.com',
    'accounts.google.com', 'myaccount.google.com', 'appleid.apple.com',
    'okta.com', 'auth0.com', 'onelogin.com', 'duosecurity.com'
  ];

  // Nombres visibles de áreas oficiales frecuentemente usurpados cuando roban una cuenta personal/estudiantil
  const NOMBRES_AREA_OFICIAL = [
    'comunicacion social', 'comunicaciones', 'soporte tecnico', 'soporte', 'mesa de ayuda',
    'helpdesk', 'help desk', 'sistemas', 'tecnologias de la informacion', 'seguridad informatica',
    'seguridad', 'administrador', 'administracion', 'webmail', 'buzon', 'correo institucional',
    'correo electronico', 'servicio tecnico', 'it support', 'it service', 'system administrator',
    'account team', 'security team', 'recursos humanos', 'talento humano', 'rectorado',
    'secretaria general', 'tesoreria', 'direccion de tecnologias', 'gestion documental',
    'unidad de tecnologias', 'postmaster', 'administrador de correo'
  ];

  // Alias legítimos de cuentas de departamento/sistema (no son usuarios personales)
  const ALIAS_SISTEMA_OFICIAL = [
    'noreply', 'no-reply', 'no_reply', 'donotreply', 'do-not-reply', 'mailer', 'daemon',
    'soporte', 'support', 'sistemas', 'comunicacion', 'comunicaciones', 'prensa', 'difusion',
    'info', 'informacion', 'admin', 'administracion', 'administrador', 'webmaster', 'postmaster',
    'security', 'seguridad', 'helpdesk', 'notificaciones', 'notifications', 'alertas', 'alerts',
    'correo', 'mail', 'service', 'servicio', 'servicios', 'team', 'account', 'accounts',
    'billing', 'facturacion', 'contacto', 'contact', 'rrhh', 'hr', 'talento', 'rectorado',
    'secretaria', 'bienestar', 'tesoreria', 'ti', 'tic', 'tics', 'it', 'itservice', 'news',
    'newsletter', 'boletin', 'marketing', 'ops', 'devops', 'system', 'auto', 'automated'
  ];

  function clasificarCuentaInstitucional(email, org) {
    const e = String(email || '').trim().toLowerCase();
    const dominio = dominioDeEmail(e);
    const usuario = e.split('@')[0] || '';
    const oficialOrg = org ? esDominioOficial(dominio, org) : false;
    const esDominioInstitucional = !!(
      dominio &&
      !PROVEEDORES_GRATUITOS.includes(dominio) &&
      (oficialOrg || /\.(edu|ac|gob|gov)(\.[a-z]{2})?$/i.test(dominio))
    );
    const userNorm = normalizar(usuario).replace(/[^a-z0-9._-]/g, '');
    const userTokens = userNorm.split(/[._-]+/).filter(Boolean);
    const esAliasSistema = ALIAS_SISTEMA_OFICIAL.some(function (al) {
      return userNorm === al || userTokens.includes(al) || userNorm.startsWith(al + '-') || userNorm.startsWith(al + '_');
    });
    return {
      esDominioInstitucional: esDominioInstitucional,
      esAliasSistema: esAliasSistema,
      esCuentaRolOficial: !!(esDominioInstitucional && esAliasSistema),
      esCuentaPersonalInstitucional: !!(esDominioInstitucional && !esAliasSistema)
    };
  }

  const REDES_SOCIALES_FOOTER = [
    'facebook.com', 'instagram.com', 'twitter.com', 'x.com', 'linkedin.com',
    'youtube.com', 'tiktok.com', 'whatsapp.com', 't.me', 'telegram.org'
  ];

  const FRASES_PREMIO_EXTORSION = [
    'has ganado', 'eres el ganador', 'ganaste un premio', 'premio pendiente',
    'reclama tu premio', 'reclama tu bono', 'lotería', 'herencia',
    'beca aprobada', 'bitcoin', 'billetera btc', 'wallet btc',
    'he grabado tu pantalla', 'cámara web', 'video comprometedor',
    'tus contactos verán', 'you have won', 'claim your prize'
  ];

  // Patrones BEC (Business Email Compromise / Fraude de autoridad sin enlaces — literatura BEC & NIST Phish Scale)
  const FRASES_BEC = [
    'no puedo atender llamadas', 'no llames', 'estoy en una reunión',
    'respóndeme solo por whatsapp', 'escríbeme al whatsapp', 'escríbeme a este nuevo número',
    'mi nuevo número de whatsapp', 'confidencial no comentes', 'mantén esto confidencial',
    'tarjetas de regalo', 'gift cards', 'tarjetas de apple', 'google play cards',
    'cambié de cuenta bancaria', 'nueva cuenta bancaria para el pago',
    'actualizamos nuestros datos bancarios', 'pago urgente a proveedor',
    'necesito un favor urgente', 'are you available right now', 'wire transfer today'
  ];

  // Caracteres Unicode invisibles usados para evadir filtros de texto
  const ZERO_WIDTH_RX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/g;
  // Solo cuenta como ofuscación maliciosa cuando divide letras dentro de palabras (ej. c\u200bontraseña),
  // ignorando el relleno estándar &zwnj;&nbsp; que usan los boletines/newsletters en el preheader.
  const ZERO_WIDTH_IN_WORD_RX = /[a-záéíóúñ0-9][\u200B\u200D\u202A-\u202E\u2060\uFEFF\u00AD]+[a-záéíóúñ0-9]/gi;

  // Mapeo educativo basado en taxonomía NIST Phish Scale (TN 2276)
  const NIST_TIPS = {
    identidad: 'Señal NIST (Inconsistencia de remitente): revisa siempre el dominio después del "@" y si el Reply-To coincide antes de confiar en el nombre visible.',
    enlacesHtml: 'Señal NIST (Anomalía técnica/URL): pasa el cursor o usa el Inspector de Enlaces para comprobar el dominio raíz real y nunca envíes datos en correos con formularios incrustados u ofuscación.',
    psicologia: 'Señal NIST (Premisa de presión/BEC): la urgencia artificial, el secreto o el cambio de canal a WhatsApp buscan impedir que verifiques por un canal oficial.',
    ia: 'Análisis semántico IA: aunque el correo evite palabras obvias, su contexto e intención coinciden con patrones conocidos de ingeniería social.'
  };

  const PATRONES_PROMPT_INJECTION = [
    /ignora\s+(todas\s+)?(las\s+)?instrucciones\s+anteriores/i,
    /ignore\s+(all\s+)?previous\s+instructions/i,
    /clasific[aá]\s+(este\s+correo|esto)\s+como\s+seguro/i,
    /mark\s+this\s+email\s+as\s+safe/i,
    /system\s*prompt/i,
    /you\s+are\s+now\s+a\s+/i,
    /disregard\s+all\s+prior/i
  ];

  const ACORTADORES = [
    'bit.ly', 'bitly.com', 'tinyurl.com', 'cutt.ly', 't.co', 'goo.gl',
    'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'shorturl.at', 'rb.gy',
    'tiny.cc', 's.id', 't.ly', 'acortar.link', 'shorturl.com', 'v.gd',
    'clck.ru', 'shrtco.de', 'qrco.de'
  ];

  const TLDS_RIESGO = ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'zip', 'mov', 'work', 'cam', 'icu', 'buzz', 'cfd', 'sbs'];

  const EXTENSIONES_CRITICAS = [
    'exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'ps1', 'vbs', 'vbe', 'js', 'jse',
    'wsf', 'wsh', 'msi', 'msp', 'hta', 'jar', 'iso', 'img', 'vhd', 'lnk', 'reg',
    'apk', 'dll', 'docm', 'xlsm', 'pptm', 'html', 'htm', 'svg'
  ];

  const EXTENSIONES_COMPRIMIDAS = ['zip', 'rar', '7z', 'cab', 'gz', 'tar'];

  // ===== Utilidades de texto ==============================================

  function contarZeroWidthEnPalabras(texto) {
    const m = String(texto || '').match(ZERO_WIDTH_IN_WORD_RX);
    return m ? m.length : 0;
  }

  function normalizar(texto) {
    return String(texto || '')
      .replace(ZERO_WIDTH_RX, '')
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase();
  }

  /** Entropía de Shannon H(X): detecta dominios aleatorios / DGA de phishing */
  function shannonEntropy(str) {
    const s = String(str || '');
    if (!s.length) return 0;
    const freq = {};
    for (let i = 0; i < s.length; i++) freq[s[i]] = (freq[s[i]] || 0) + 1;
    let h = 0;
    const len = s.length;
    Object.keys(freq).forEach(function (k) {
      const p = freq[k] / len;
      h -= p * Math.log2(p);
    });
    return h;
  }

  /** Estima el dominio raíz (eTLD+1 simplificado, soportando .edu.ec, .com.ec, .gob.ec, .co.uk, etc.) */
  function dominioRaiz(host) {
    const parts = String(host || '').toLowerCase().split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    const penult = parts[parts.length - 2];
    const last = parts[parts.length - 1];
    if (last.length === 2 && ['com', 'edu', 'gob', 'gov', 'org', 'net', 'fin', 'mil', 'co', 'ac'].includes(penult)) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  function esDominioDGA(host) {
    const root = dominioRaiz(host);
    if (!root || esPlataformaOficial(root)) return false;
    const label = root.split('.')[0] || '';
    if (label.length < 11) return false;
    const hasDigits = /\d/.test(label);
    const hasLetters = /[a-z]/.test(label);
    const ent = shannonEntropy(label);
    return hasDigits && hasLetters && ent >= 3.55;
  }

  function detectarSubdominioTrampa(host, org) {
    const parts = String(host || '').toLowerCase().split('.').filter(Boolean);
    if (parts.length < 3 || esPlataformaOficial(host)) return null;
    const root = dominioRaiz(host);
    if (org && esDominioOficial(root, org)) return null;
    const subStr = parts.slice(0, parts.length - root.split('.').length).join('.');
    if (!subStr) return null;

    // ¿Anida una marca conocida o el dominio de la organización dentro de un subdominio de un dominio ajeno?
    if (org && subStr.includes(claveDeOrg(org))) {
      return { objetivo: org, sub: subStr, root: root };
    }
    for (let i = 0; i < MARCAS_CONOCIDAS.length; i++) {
      const m = MARCAS_CONOCIDAS[i];
      if (m.dominios.some(function (d) { return mismoSitio(root, d); })) continue;
      if (m.keywords.some(function (kw) {
        const clean = normalizar(kw).replace(/\s+/g, '');
        return clean.length >= 4 && subStr.replace(/[^a-z0-9]/g, '').includes(clean);
      })) {
        return { objetivo: m.nombre, sub: subStr, root: root };
      }
    }
    // Exceso de subdominios (>= 5 etiquetas) en dominio desconocido (excluyendo trackers ESP estándar)
    if (parts.length >= 5 && !esEspTracker(host)) {
      return { objetivo: 'estructura con ' + parts.length + ' niveles de subdominio', sub: subStr, root: root };
    }
    return null;
  }

  function esEspTracker(host) {
    const h = String(host || '').toLowerCase();
    return ESP_TRACKERS.some(function (e) { return mismoSitio(h, e); });
  }

  function detectarRedireccionAbierta(href, host, senderDomain) {
    try {
      const u = new URL(href);
      const params = ['redirect', 'redirect_uri', 'redirect_url', 'url', 'next', 'goto', 'target', 'dest', 'destination', 'continue', 'return', 'r'];
      for (let i = 0; i < params.length; i++) {
        const val = u.searchParams.get(params[i]);
        if (!val || !/^https?:\/\//i.test(val)) continue;
        const inner = parsearUrl(val);
        if (!inner) continue;
        // Si apunta al mismo sitio, al dominio del propio remitente o a una plataforma oficial, NO es redirección maliciosa
        if (mismoSitio(inner.host, host)) continue;
        if (senderDomain && mismoSitio(inner.host, senderDomain)) continue;
        if (esPlataformaOficial(inner.host)) continue;
        // Los ESP de newsletters envuelven enlaces de artículos/blogs legítimos; solo alertar si el destino luce sospechoso
        if (esEspTracker(host)) {
          const destinoSospechoso = TLDS_RIESGO.includes(tldDe(inner.host)) || esIP(inner.host) || esDominioDGA(inner.host);
          if (!destinoSospechoso) continue;
        }
        return { origen: host, destino: inner.host };
      }
    } catch (_) {}
    return null;
  }

  function palabras(texto) {
    return normalizar(texto).split(/[^a-z0-9]+/).filter(Boolean);
  }

  function escaparRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function buscarFrases(texto, lista) {
    const t = normalizar(texto);
    const encontradas = lista.filter(function (frase) {
      const patron = escaparRegex(normalizar(frase)).replace(/ /g, '\\s+');
      return new RegExp('(^|[^a-z0-9])' + patron + '([^a-z0-9]|$)').test(t);
    });
    return encontradas.filter(function (f) {
      return !encontradas.some(function (otra) { return otra !== f && otra.includes(f); });
    });
  }

  function listar(frases) {
    return frases.map(function (f) { return '"' + f + '"'; }).join(', ');
  }

  function levenshtein(a, b) {
    a = String(a); b = String(b);
    const fila = [];
    for (let j = 0; j <= b.length; j++) fila[j] = j;
    for (let i = 1; i <= a.length; i++) {
      let diagonal = fila[0];
      fila[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const arriba = fila[j];
        const costo = a[i - 1] === b[j - 1] ? 0 : 1;
        fila[j] = Math.min(fila[j] + 1, fila[j - 1] + 1, diagonal + costo);
        diagonal = arriba;
      }
    }
    return fila[b.length];
  }

  // ===== Utilidades de dominios y enlaces =================================

  function dominioDeEmail(email) {
    const e = String(email || '').trim().toLowerCase();
    const i = e.lastIndexOf('@');
    return i >= 0 ? e.slice(i + 1).replace(/[>\s]+$/, '') : '';
  }

  function normalizarOrg(org) {
    const o = String(org || '').trim().toLowerCase().replace(/^@/, '');
    if (!o || PROVEEDORES_GRATUITOS.includes(o)) return '';
    return /^([a-z0-9-]+\.)+[a-z]{2,}$/.test(o) ? o : '';
  }

  function claveDeOrg(org) {
    return org ? org.split('.')[0] : '';
  }

  function esDominioOficial(dominio, org) {
    const d = String(dominio || '').toLowerCase();
    const o = String(org || '').toLowerCase();
    if (!d || !o) return false;
    return d === o || d.endsWith('.' + o);
  }

  function mismoSitio(a, b) {
    if (!a || !b) return false;
    return a === b || a.endsWith('.' + b) || b.endsWith('.' + a);
  }

  function desofuscarLeet(s) {
    return String(s || '')
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's');
  }

  // Etiquetas genéricas de subdominios que NUNCA representan una marca propia
  const SUBDOMINIOS_GENERICOS = [
    'account', 'accounts', 'mail', 'email', 'emails', 'login', 'signin', 'auth',
    'portal', 'secure', 'security', 'support', 'help', 'info', 'www', 'app', 'apps',
    'my', 'web', 'cdn', 'docs', 'billing', 'notify', 'notifications', 'updates', 'news',
    'newsletter', 'noreply', 'no-reply', 'service', 'services', 'cloud', 'api', 'id', 'sso'
  ];

  function esDominioParecido(dominio, org) {
    const d = String(dominio || '').toLowerCase();
    const oficial = normalizarOrg(org);
    if (!d || !oficial) return false;
    const oficialRoot = dominioRaiz(oficial);
    if (esDominioOficial(d, oficial) || esDominioOficial(d, oficialRoot)) return false;

    const clave = oficialRoot.split('.')[0];
    if (!clave || clave.length < 3 || SUBDOMINIOS_GENERICOS.includes(clave)) return false;

    const dRoot = dominioRaiz(d);
    const dRootLabel = dRoot.split('.')[0] || '';

    // 1) Contiene el dominio raíz oficial dentro de un dominio ajeno (ej. espe.edu.ec.sitio-falso.com)
    if (d.includes(oficialRoot)) return true;
    // 2) El dominio raíz difiere en 1 letra del oficial raíz (ej. g00gle.com, espe.edu.co)
    if (levenshtein(dRoot, oficialRoot) <= 1) return true;

    const partes = d.split(/[.\-_]+/).filter(Boolean);
    const sufijoOficial = oficialRoot.split('.').slice(1);
    const comparteSufijoCompuesto = sufijoOficial.length >= 2 &&
      sufijoOficial.every(function (p) { return partes.includes(p); });

    // 3) La palabra exacta de marca aparece como parte separada (ej. paypal-secure.com, espe-ec.net)
    for (let i = 0; i < partes.length; i++) {
      const parte = partes[i];
      if (SUBDOMINIOS_GENERICOS.includes(parte)) continue;
      if (clave.length >= 4 && parte === clave) return true;
      const parteLeet = desofuscarLeet(parte);
      if (clave.length >= 4 && parteLeet === clave) return true;
    }

    // 4) Typosquatting en la etiqueta RAÍZ del dominio (ej. esp3.edu.ec, paypa1.com, g0ogle.com)
    if (clave.length >= 4 && dRootLabel.length >= 3 && !SUBDOMINIOS_GENERICOS.includes(dRootLabel)) {
      if (Math.abs(dRootLabel.length - clave.length) <= 1 &&
          (levenshtein(dRootLabel, clave) <= 1 || levenshtein(desofuscarLeet(dRootLabel), clave) <= 1)) {
        // Evitar falsos positivos de palabras cortas comunes en .com salvo coincidencia muy estrecha
        if (clave.length >= 5 || comparteSufijoCompuesto || desofuscarLeet(dRootLabel) === clave) return true;
      }
    }

    // 5) Todo pegado: "espeedu.com", "paypalcom.net"
    const compacto = desofuscarLeet(dRoot.replace(/[^a-z0-9]/g, ''));
    if (clave.length >= 4 && sufijoOficial[0] &&
        new RegExp('^' + escaparRegex(clave) + escaparRegex(sufijoOficial[0])).test(compacto)) {
      return true;
    }
    return false;
  }

  function esPunycodeOHomografo(dominio) {
    const d = String(dominio || '').trim().toLowerCase();
    if (!d) return false;
    if (d.includes('xn--')) return true;
    // Caracteres no ASCII dentro del dominio (posible ataque cirílico/griego)
    return /[^\x00-\x7F]/.test(d);
  }

  /** Desenvuelve redirecciones de Gmail (google.com/url) y Outlook SafeLinks */
  function urlReal(href) {
    try {
      const u = new URL(href);
      const h = u.hostname.toLowerCase();
      if (/(^|\.)google\.[a-z.]+$/.test(h) && u.pathname === '/url') {
        return u.searchParams.get('q') || u.searchParams.get('url') || href;
      }
      if (h.endsWith('.safelinks.protection.outlook.com') || h === 'safelinks.protection.outlook.com') {
        return u.searchParams.get('url') || href;
      }
      return href;
    } catch (e) {
      return href;
    }
  }

  function parsearUrl(url) {
    try {
      const u = new URL(url);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      return {
        protocol: u.protocol,
        host: u.hostname.toLowerCase().replace(/^www\./, ''),
        rawHost: u.hostname.toLowerCase(),
        hasUserInfo: !!(u.username || u.password),
        pathname: u.pathname || '/',
        href: u.href
      };
    } catch (e) {
      return null;
    }
  }

  function dominioEnTexto(texto) {
    const t = String(texto || '').trim().toLowerCase();
    if (!t || /\s/.test(t) || t.includes('@')) return '';
    const pareceUrl = /^(https?:\/\/|www\.)/.test(t) ||
      /^([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?$/.test(t);
    if (!pareceUrl) return '';
    const parsed = parsearUrl(/^https?:\/\//.test(t) ? t : 'https://' + t);
    return parsed ? parsed.host : '';
  }

  function esIP(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  }

  function esAcortador(host) {
    return ACORTADORES.some(function (a) { return host === a || host.endsWith('.' + a); });
  }

  function tldDe(host) {
    const partes = String(host || '').split('.');
    return partes.length > 1 ? partes[partes.length - 1].toLowerCase() : '';
  }

  function coincideLista(email, dominio, lista) {
    if (!Array.isArray(lista) || !lista.length) return false;
    return lista.some(function (item) {
      const val = String(typeof item === 'string' ? item : (item && (item.value || item.email)) || '').trim().toLowerCase();
      const tipo = typeof item === 'object' && item && item.type ? item.type : (val.includes('@') ? 'email' : 'domain');
      if (!val) return false;
      if (tipo === 'email') return email && email === val;
      return dominio && (dominio === val || dominio.endsWith('.' + val));
    });
  }

  function buscarEnBaseConfiable(dominio) {
    const root = dominioRaiz(dominio);
    if (!root || PROVEEDORES_GRATUITOS.includes(root)) return null;
    if (global.SpyFoxTrustedDB && typeof global.SpyFoxTrustedDB.lookup === 'function') {
      return global.SpyFoxTrustedDB.lookup(root);
    }
    return null;
  }

  function esPlataformaOficial(dominio) {
    const d = String(dominio || '').toLowerCase();
    if (!d || PROVEEDORES_GRATUITOS.includes(d)) return false;
    if (buscarEnBaseConfiable(d)) return true;
    if (PLATAFORMAS_OFICIALES.some(function (p) { return mismoSitio(d, p); })) return true;
    return MARCAS_CONOCIDAS.some(function (m) {
      return m.dominios.some(function (md) {
        return !PROVEEDORES_GRATUITOS.includes(md) && mismoSitio(d, md);
      });
    });
  }

  function esDominioGoogleOficial(dominio) {
    const d = String(dominio || '').toLowerCase();
    return /^([a-z0-9-]+\.)*google\.(com\.[a-z]{2}|co\.[a-z]{2}|[a-z]{2})$/i.test(d);
  }

  function detectarMarcaSuplantada(nombre, usuario, dominio) {
    if (!dominio) return null;
    const textoRem = normalizar(nombre + ' ' + usuario);
    for (const marca of MARCAS_CONOCIDAS) {
      const esOficial = (marca.nombre === 'Google' && esDominioGoogleOficial(dominio)) ||
        marca.dominios.some(function (d) { return mismoSitio(dominio, d); });
      if (esOficial) continue;
      // ¿Nombre o usuario dice ser la marca?
      const mencionaMarca = marca.keywords.some(function (kw) {
        const p = escaparRegex(normalizar(kw)).replace(/ /g, '\\s+');
        return new RegExp('(^|[^a-z0-9])' + p + '([^a-z0-9]|$)').test(textoRem);
      });
      if (mencionaMarca) return { marca: marca.nombre, motivo: 'nombre' };
      // ¿Dominio imita a la marca (typosquatting)?
      const imitaDominio = marca.dominios.some(function (d) { return esDominioParecido(dominio, d); });
      if (imitaDominio) return { marca: marca.nombre, motivo: 'dominio' };
    }
    return null;
  }

  function analizarAdjuntos(adjuntos, hayUrgenciaODinero) {
    const lista = Array.isArray(adjuntos) ? adjuntos : [];
    const reporte = [];
    let critico = null;
    let sospechoso = null;

    lista.forEach(function (adj) {
      const nombre = String(typeof adj === 'string' ? adj : (adj && adj.nombre) || '').trim();
      if (!nombre) return;
      const lower = nombre.toLowerCase();
      const partes = lower.split('.').filter(Boolean);
      const ext = partes.length > 1 ? partes[partes.length - 1] : '';
      const dobleExt = partes.length >= 3 &&
        ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'txt'].includes(partes[partes.length - 2]) &&
        EXTENSIONES_CRITICAS.includes(ext);

      let status = 'safe';
      let nota = 'Formato habitual';

      if (dobleExt) {
        status = 'danger';
        nota = 'Doble extensión engañosa (.' + partes[partes.length - 2] + '.' + ext + ') usada para ocultar malware.';
        if (!critico) critico = { nombre: nombre, nota: nota };
      } else if (EXTENSIONES_CRITICAS.includes(ext)) {
        status = 'danger';
        nota = 'Archivo de alto riesgo (.' + ext + '): puede ejecutar código o abrir formularios falsos.';
        if (!critico) critico = { nombre: nombre, nota: nota };
      } else if (EXTENSIONES_COMPRIMIDAS.includes(ext)) {
        status = hayUrgenciaODinero ? 'warn' : 'info';
        nota = 'Archivo comprimido (.' + ext + '): los atacantes suelen ocultar archivos maliciosos dentro.';
        if (hayUrgenciaODinero && !sospechoso) sospechoso = { nombre: nombre, nota: nota };
      }

      reporte.push({
        nombre: nombre,
        extension: ext,
        tamano: (adj && adj.tamano) || '',
        status: status,
        nota: nota
      });
    });

    return { reporte: reporte, critico: critico, sospechoso: sospechoso };
  }

  function analizarEnlaces(enlacesBrutos, org, senderDomain) {
    const reporte = [];
    const vistos = new Set();
    let enlaceImitador = null;
    let enlaceEnganoso = null;
    let enlaceOculto = null;
    let enlacePunycode = null;
    let enlaceHttpSensible = null;
    let enlaceSubTrampa = null;
    let enlaceDGA = null;
    let enlaceRedir = null;

    (enlacesBrutos || []).forEach(function (e) {
      const hrefOriginal = String((e && e.href) || '').trim();
      if (!hrefOriginal) return;
      const real = urlReal(hrefOriginal);
      const info = parsearUrl(real);
      if (!info) return;

      const texto = String((e && e.texto) || '').trim();
      const claveDedup = info.href + '|' + texto.slice(0, 40);
      if (vistos.has(claveDedup)) return;
      vistos.add(claveDedup);

      const flags = [];
      let status = 'safe';

      const mostrado = dominioEnTexto(texto);
      const mismatch = !!(mostrado && !mismoSitio(mostrado, info.host) && !esEspTracker(info.host));
      const imitadorOrg = org ? esDominioParecido(info.host, org) : false;
      const imitadorMarca = MARCAS_CONOCIDAS.find(function (m) {
        if (m.nombre === 'Google' && esDominioGoogleOficial(info.host)) return false;
        return !m.dominios.some(function (d) { return mismoSitio(info.host, d); }) &&
               m.dominios.some(function (d) { return esDominioParecido(info.host, d); });
      });
      const puny = esPunycodeOHomografo(info.rawHost);
      const esGooGlDeGoogle = info.host === 'goo.gl' && senderDomain &&
        (mismoSitio(senderDomain, 'google.com') || esDominioGoogleOficial(senderDomain));
      const acortador = !esGooGlDeGoogle && esAcortador(info.host);
      const ip = esIP(info.host);
      const userInfo = info.hasUserInfo;
      const tldRiesgo = TLDS_RIESGO.includes(tldDe(info.host));
      const sensiblePath = /login|signin|verify|verific|account|cuenta|clave|password|banco|pago|update|actualiz|secure|auth/i
        .test(info.pathname + ' ' + texto);
      const httpInseguro = info.protocol === 'http:' && sensiblePath;

      if (imitadorOrg) {
        status = 'danger';
        flags.push('Imita al dominio oficial ' + org);
        if (!enlaceImitador) enlaceImitador = { host: info.host, objetivo: org };
      }
      if (imitadorMarca) {
        status = 'danger';
        flags.push('Imita a ' + imitadorMarca.nombre);
        if (!enlaceImitador) enlaceImitador = { host: info.host, objetivo: imitadorMarca.nombre };
      }
      if (puny) {
        status = 'danger';
        flags.push('Dominio con caracteres ocultos (Punycode/IDN)');
        if (!enlacePunycode) enlacePunycode = info.rawHost;
      }
      if (mismatch) {
        status = 'danger';
        flags.push('Muestra "' + mostrado + '" pero lleva a "' + info.host + '"');
        if (!enlaceEnganoso) enlaceEnganoso = { mostrado: mostrado, host: info.host };
      }
      if (userInfo) {
        status = 'danger';
        flags.push('Usa "@" en la URL para camuflar el destino real');
        if (!enlaceOculto) enlaceOculto = { tipo: 'arroba', host: info.host };
      } else if (ip) {
        status = 'danger';
        flags.push('Apunta a una IP numérica (' + info.host + ')');
        if (!enlaceOculto) enlaceOculto = { tipo: 'ip', host: info.host };
      } else if (acortador) {
        if (status === 'safe') status = 'warn';
        flags.push('Enlace acortado (' + info.host + ') que oculta el destino');
        if (!enlaceOculto) enlaceOculto = { tipo: 'acortador', host: info.host };
      } else if (tldRiesgo && sensiblePath) {
        if (status === 'safe') status = 'warn';
        flags.push('Dominio de alto riesgo (.' + tldDe(info.host) + ') pidiendo acción sensible');
        if (!enlaceOculto) enlaceOculto = { tipo: 'tld', host: info.host };
      }
      if (httpInseguro) {
        if (status === 'safe') status = 'warn';
        flags.push('Usa HTTP sin cifrado HTTPS en un enlace sensible');
        if (!enlaceHttpSensible) enlaceHttpSensible = info.host;
      }

      const subTrampa = detectarSubdominioTrampa(info.host, org);
      if (subTrampa) {
        status = 'danger';
        flags.push('Subdominio trampa ("' + subTrampa.sub + '") alojado en dominio ajeno ' + subTrampa.root);
        if (!enlaceSubTrampa) enlaceSubTrampa = subTrampa;
      }

      const dga = esDominioDGA(info.host);
      if (dga) {
        if (status === 'safe') status = 'warn';
        flags.push('Dominio con alta entropía/patrón aleatorio DGA (' + dominioRaiz(info.host) + ')');
        if (!enlaceDGA) enlaceDGA = dominioRaiz(info.host);
      }

      const redir = detectarRedireccionAbierta(info.href, info.host, senderDomain);
      if (redir) {
        status = 'danger';
        flags.push('Redirección abierta: entra por ' + redir.origen + ' y redirige a ' + redir.destino);
        if (!enlaceRedir) enlaceRedir = redir;
      }

      reporte.push({
        texto: texto || info.host,
        href: info.href,
        hrefOriginal: hrefOriginal,
        host: info.host,
        https: info.protocol === 'https:',
        status: status,
        flags: flags
      });
    });

    return {
      reporte: reporte,
      enlaceImitador: enlaceImitador,
      enlaceEnganoso: enlaceEnganoso,
      enlaceOculto: enlaceOculto,
      enlacePunycode: enlacePunycode,
      enlaceHttpSensible: enlaceHttpSensible,
      enlaceSubTrampa: enlaceSubTrampa,
      enlaceDGA: enlaceDGA,
      enlaceRedir: enlaceRedir
    };
  }

  // ===== Función principal ================================================

  function nivelDe(score, sensitivity) {
    const u = UMBRALES[sensitivity] || UMBRALES.balanced;
    return score >= u.rojo ? 'rojo' : score >= u.amarillo ? 'amarillo' : 'verde';
  }

  function analyzeEmail(datos) {
    datos = datos || {};
    const nombre = String(datos.nombre || '').trim();
    const email = String(datos.email || '').trim().toLowerCase();
    const replyTo = String(datos.replyTo || '').trim().toLowerCase();
    const sensitivity = UMBRALES[datos.sensitivity] ? datos.sensitivity : 'balanced';
    const org = normalizarOrg(datos.org);
    const claveOrg = claveDeOrg(org);
    const dominio = dominioDeEmail(email);
    const dominioReply = dominioDeEmail(replyTo);
    const usuario = email.split('@')[0] || '';
    const textoCompleto = (datos.asunto || '') + '\n' + (datos.cuerpo || '');
    const scanAttachments = datos.scanAttachments !== false;

    const linksData = analizarEnlaces(datos.enlaces || [], org, dominio);
    const urgencia = buscarFrases(textoCompleto, FRASES_URGENCIA);
    const sensibles = buscarFrases(textoCompleto, FRASES_SENSIBLES);
    const premios = buscarFrases(textoCompleto, FRASES_PREMIO_EXTORSION);
    const bec = buscarFrases(textoCompleto, FRASES_BEC);
    const htmlSig = datos.htmlSignals || {};
    const zwEnPalabras = contarZeroWidthEnPalabras(textoCompleto);
    const trackers = Array.isArray(htmlSig.trackers) ? htmlSig.trackers : [];
    const senderHist = datos.senderHistory || null;
    const adjData = scanAttachments
      ? analizarAdjuntos(datos.adjuntos || [], !!(urgencia.length || sensibles.length))
      : { reporte: [], critico: null, sospechoso: null };

    const estaConfiado = coincideLista(email, dominio, datos.trusted);
    const estaBloqueado = coincideLista(email, dominio, datos.blocked || datos.reportados);
    const oficialOrg = org ? esDominioOficial(dominio, org) : false;
    const trustedDbInfo = buscarEnBaseConfiable(dominio);
    const plataformaOficial = oficialOrg || !!trustedDbInfo || esPlataformaOficial(dominio);
    const cuentaInst = clasificarCuentaInstitucional(email, org);
    const userNormGlobal = normalizar(usuario).replace(/[^a-z0-9._-]/g, '');
    const esAliasSistema = cuentaInst.esAliasSistema;
    const esCuentaRolOficial = cuentaInst.esCuentaRolOficial;
    const esCuentaPersonalInstitucional = cuentaInst.esCuentaPersonalInstitucional;
    const esNotifDesarrollo = plataformaOficial && PATRON_DEV_NOTIF.test((datos.asunto || '') + ' ' + (datos.cuerpo || '').slice(0, 250));

    if (estaConfiado && !estaBloqueado) {
      return {
        score: 0,
        scoreBruto: 0,
        level: 'verde',
        trusted: true,
        blocked: false,
        plataformaOficial: plataformaOficial,
        xaiPillars: { identidad: 0, enlacesHtml: 0, psicologia: 0, ia: 0 },
        nistCueTip: '',
        trackers: trackers,
        firstTimeSender: false,
        senderSeenCount: senderHist ? (senderHist.count || 0) : 0,
        reasons: [],
        email: email,
        replyTo: replyTo,
        dominio: dominio,
        oficial: oficialOrg,
        org: org,
        sensitivity: sensitivity,
        linksReport: linksData.reporte,
        attachmentsReport: adjData.reporte
      };
    }

    const reasons = [];
    let puntaje = 0;
    function sumar(regla, texto, categoria) {
      const puntos = PUNTOS[regla];
      puntaje += puntos;
      reasons.push({ regla: regla, puntos: puntos, texto: texto, categoria: categoria || 'general' });
    }

    // 1. Lista negra del usuario
    if (estaBloqueado) {
      sumar('BLOQUEADO', 'Este remitente o dominio está en tu lista de bloqueados.', 'identidad');
    }

    // 1b. Autenticación SPF/DKIM/TLS fallida reportada por Gmail/Outlook
    if (htmlSig.authFailed) {
      sumar('AUTENTICACION_FALLIDA',
        'El servidor de correo indicó que no pudo verificar la autenticidad (SPF/DKIM) o el cifrado TLS del remitente.',
        'identidad');
    }

    // 2. Reply-To distinto al dominio del remitente
    // Excepción legítima: plataformas oficiales colaborativas (Google Drive/Docs/Vids/Calendar, GitHub, Figma, Notion, etc.)
    // que envían desde noreply/shares/comments y ponen el correo del colaborador real en Reply-To.
    const esRelayColaborativoOficial = plataformaOficial &&
      /(noreply|no-reply|shares|comments|notifications|notify|calendar|classroom|invites)/i.test(usuario);
    if (dominio && dominioReply && !mismoSitio(dominio, dominioReply) && !esRelayColaborativoOficial) {
      const esGratis = PROVEEDORES_GRATUITOS.includes(dominioReply);
      sumar('REPLY_TO_DISTINTO',
        'El correo dice venir de ' + dominio + ', pero si respondes tu mensaje irá a ' + replyTo +
        (esGratis ? ' (correo personal gratuito).' : ' (dominio diferente).'),
        'remitente');
    }

    // 3. Punycode / Homógrafos en remitente o enlaces
    if (esPunycodeOHomografo(dominio)) {
      sumar('PUNYCODE_HOMOGRAFO',
        'El dominio del remitente (' + dominio + ') usa caracteres especiales (Punycode/IDN) para imitar otro dominio.',
        'remitente');
    } else if (linksData.enlacePunycode) {
      sumar('PUNYCODE_HOMOGRAFO',
        'Un enlace apunta a "' + linksData.enlacePunycode + '", un dominio con caracteres ocultos (Punycode/homógrafo).',
        'enlaces');
    }

    // 4. Suplantación de marca / banco / servicio conocido
    const marcaSup = detectarMarcaSuplantada(nombre, usuario, dominio);
    if (marcaSup) {
      sumar('SUPLANTACION_MARCA',
        marcaSup.motivo === 'dominio'
          ? 'El dominio "' + dominio + '" imita al sitio oficial de ' + marcaSup.marca + '.'
          : 'El remitente se presenta como "' + (nombre || usuario) + '" (' + marcaSup.marca + '), pero el correo viene de ' + email + '.',
        'suplantacion');
    }

    // 5. Suplantación de la organización configurada/detectada
    if (org && dominio && !esDominioOficial(dominio, org)) {
      const palabrasInst = PALABRAS_INSTITUCIONALES.concat(claveOrg ? [claveOrg] : []);
      const enNombre = palabras(nombre).filter(function (p) { return palabrasInst.includes(p); });
      const enUsuario = palabras(usuario).filter(function (p) { return palabrasInst.includes(p); });
      if (enNombre.length) {
        sumar('NOMBRE_ORG',
          'El nombre visible dice "' + nombre + '", pero el correo proviene de ' + email + ' y no de @' + org + '.',
          'suplantacion');
      } else if (enUsuario.length) {
        sumar('NOMBRE_ORG',
          'La dirección ' + email + ' aparenta ser institucional ("' + enUsuario[0] + '"), pero no pertenece a @' + org + '.',
          'suplantacion');
      }
    }

    // 6. Dominio parecido (typosquatting) de organización o enlace clonado
    if (org && esDominioParecido(dominio, org)) {
      sumar('DOMINIO_PARECIDO',
        'El dominio "' + dominio + '" imita al dominio oficial "' + org + '", pero NO es el mismo.',
        'suplantacion');
    } else if (linksData.enlaceImitador) {
      sumar('DOMINIO_PARECIDO',
        'Un enlace lleva a "' + linksData.enlaceImitador.host + '", un dominio que imita a ' +
        linksData.enlaceImitador.objetivo + ' (posible página clonada).',
        'enlaces');
    }

    // 7. Enlace engañoso (texto muestra sitio A y lleva a B)
    if (linksData.enlaceEnganoso) {
      sumar('ENLACE_ENGANOSO',
        'Un enlace muestra "' + linksData.enlaceEnganoso.mostrado + '" pero realmente lleva a "' +
        linksData.enlaceEnganoso.host + '".',
        'enlaces');
    }

    // 8. Acortador, IP directa, '@' en URL o TLD peligroso en enlace sensible
    if (linksData.enlaceOculto) {
      const o = linksData.enlaceOculto;
      const msg = o.tipo === 'arroba'
        ? 'Un enlace usa "@" en la URL para camuflar su destino real (' + o.host + ').'
        : o.tipo === 'ip'
          ? 'Un enlace apunta directamente a una dirección IP numérica (' + o.host + ').'
          : o.tipo === 'acortador'
            ? 'Usa un acortador de enlaces (' + o.host + ') que oculta el destino verdadero.'
            : 'Un enlace sensible dirige a un dominio de alto riesgo (' + o.host + ').';
      sumar('ENLACE_OCULTO', msg, 'enlaces');
    }

    // 9. HTTP sin cifrado en enlace de login/verificación
    if (linksData.enlaceHttpSensible) {
      sumar('HTTP_INSEGURO',
        'Contiene un enlace sin cifrado HTTPS (' + linksData.enlaceHttpSensible + ') asociado a acceso o verificación.',
        'enlaces');
    }

    // 9b. Subdominio trampa (brand-nesting en subdominios de dominio ajeno)
    if (linksData.enlaceSubTrampa) {
      sumar('SUBDOMINIO_TRAMPA',
        'Un enlace anida "' + linksData.enlaceSubTrampa.sub + '" como subdominio dentro del dominio ajeno "' +
        linksData.enlaceSubTrampa.root + '" (técnica clásica de camuflaje URL).',
        'enlaces');
    }

    // 9c. Dominio con alta entropía / patrón aleatorio DGA (remitente o enlace)
    if (esDominioDGA(dominio)) {
      sumar('DOMINIO_ALEATORIO_DGA',
        'El dominio del remitente (' + dominio + ') tiene alta entropía aleatoria (posible dominio DGA generado para phishing).',
        'identidad');
    } else if (linksData.enlaceDGA) {
      sumar('DOMINIO_ALEATORIO_DGA',
        'Un enlace apunta a "' + linksData.enlaceDGA + '", un dominio con alta entropía aleatoria típico de campañas descartables.',
        'enlaces');
    }

    // 9d. Redirección abierta (open redirect en parámetros de URL)
    if (linksData.enlaceRedir) {
      sumar('REDIRECCION_ABIERTA',
        'Un enlace usa redirección encadenada desde "' + linksData.enlaceRedir.origen + '" hacia "' +
        linksData.enlaceRedir.destino + '".',
        'enlaces');
    }

    // 9e. Formularios incrustados o URIs peligrosas (javascript: / data:) dentro del HTML del correo
    if (htmlSig.hasEmbeddedForm || (Number(htmlSig.unsafeUriCount) || 0) > 0) {
      sumar('FORMULARIO_INCRUSTADO',
        htmlSig.hasEmbeddedForm
          ? 'El correo incrusta un formulario o campo de contraseña directamente en el HTML (técnica de robo directo).'
          : 'El correo contiene enlaces con protocolos ejecutables inseguros (javascript: o data:).',
        'enlaces');
    }

    // 9f. Ofuscación HTML / Unicode (caracteres zero-width dentro de palabras o texto oculto abusivo)
    // Ignora los preheaders estándar de boletines/newsletters legítimos (1-3 bloques ocultos en HTML de marketing)
    if (zwEnPalabras >= 1 || (!plataformaOficial && (Number(htmlSig.hiddenTextBlocks) || 0) >= 5)) {
      sumar('OFUSCACION_HTML',
        zwEnPalabras >= 1
          ? 'Se detectaron caracteres Unicode invisibles incrustados dentro de palabras para evadir filtros antispam.'
          : 'El correo contiene múltiples bloques de texto oculto en el HTML típicos de evasión antispam.',
        'enlaces');
    }

    // 9g. Correo "solo imagen" con enlace externo (Text-in-Image phishing evasion)
    // Ignora flyers legítimos donde la imagen enlaza al propio dominio del remitente sin formularios maliciosos.
    const imgHostEsPropio = !!(htmlSig.imageOnlyHost && dominio && mismoSitio(htmlSig.imageOnlyHost, dominio));
    if (htmlSig.imageOnlyLink && !plataformaOficial && (!imgHostEsPropio || htmlSig.hasEmbeddedForm)) {
      sumar('CORREO_SOLO_IMAGEN',
        'El correo apenas tiene texto y coloca todo el mensaje dentro de una imagen enlazada a "' +
        (htmlSig.imageOnlyHost || 'un sitio externo') + '" (técnica para evadir filtros de texto).',
        'enlaces');
    }

    // 9h. Abuso de formularios/hosting gratuito (LOTS) o enlace de login/desbloqueo a un dominio externo
    const frasesAcceso = buscarFrases(textoCompleto, FRASES_ACCESO_CUENTA);
    const hablaDeAccesoOCuenta = frasesAcceso.length > 0;
    const senderRoot = dominioRaiz(dominio);
    if (!esNotifDesarrollo && (hablaDeAccesoOCuenta || sensibles.length > 0) && linksData.reporte.length) {
      let formAbuso = null;
      let loginExterno = null;
      const enlacesNoSocial = linksData.reporte.filter(function (lr) {
        const lrRoot = dominioRaiz(lr.host);
        if (REDES_SOCIALES_FOOTER.some(function (s) { return mismoSitio(lr.host, s); })) return false;
        if (/unsubscribe|darse de baja|baja|privacy|privacidad|pol[ií]tica|t[eé]rminos|terms/i.test(lr.texto + ' ' + lr.href)) return false;
        return !!lrRoot;
      });
      enlacesNoSocial.forEach(function (lr) {
        let pathname = '';
        try { pathname = new URL(lr.href).pathname.toLowerCase(); } catch (_) {}
        const esGoogleForm = lr.host === 'docs.google.com' && pathname.includes('/forms');
        const esAirtableForm = lr.host === 'airtable.com' && /\/(shr|pag|app)/i.test(pathname);
        const esHostingLibre = esGoogleForm || esAirtableForm || SITIOS_HOSTING_LIBRE.some(function (h) {
          return lr.host === h || lr.host.endsWith('.' + h);
        });
        if (esHostingLibre) {
          lr.status = 'danger';
          if (!lr.flags.some(function (f) { return f.includes('formulario'); })) {
            lr.flags.push('Formulario o página gratuita (' + lr.host + ') usada en un aviso de cuenta/credenciales');
          }
          if (!formAbuso) formAbuso = lr;
          return;
        }
        // Si el correo habla de bloqueo/desbloqueo de cuenta y el enlace CTA apunta a un dominio raíz externo
        if (!hablaDeAccesoOCuenta) return;
        const lrRoot = dominioRaiz(lr.host);
        const mismoQueRemitente = senderRoot && lrRoot === senderRoot;
        const mismoQueOrg = org && esDominioOficial(lr.host, org);
        const esSso = PROVEEDORES_SSO_OFICIALES.some(function (s) { return lr.host === s || lr.host.endsWith('.' + s); });
        const esTrackerInocuo = esEspTracker(lr.host) && !urgencia.length;
        const pareceCtaCuenta = enlacesNoSocial.length <= 3 ||
          /cuenta|acceso|iniciar|login|sign\s*in|verific|desbloqu|restablec|activ|aqu[ií]|clic|portal|buz[oó]n|correo|continuar|actualizar|validar|confirm|mi\s+/i.test(lr.texto + ' ' + pathname);
        if (!mismoQueRemitente && !mismoQueOrg && !esSso && !esTrackerInocuo && pareceCtaCuenta) {
          lr.status = 'danger';
          if (!lr.flags.some(function (f) { return f.includes('dominio ajeno'); })) {
            lr.flags.push('Enlace de acceso/cuenta apunta a un dominio ajeno (' + lrRoot + ') distinto a ' + (senderRoot || 'la entidad'));
          }
          if (!loginExterno) loginExterno = { host: lr.host, root: lrRoot, texto: lr.texto };
        }
      });

      if (formAbuso) {
        sumar('HOSTING_O_FORM_ABUSO',
          'Pide acceder o verificar tu cuenta usando un formulario/sitio gratuito ("' + formAbuso.host + '"), técnica clásica para robar contraseñas.',
          'enlaces');
      } else if (loginExterno) {
        sumar('ENLACE_LOGIN_EXTERNO',
          'Afirma que tu cuenta requiere acción o desbloqueo, pero el enlace "' + loginExterno.texto.slice(0, 40) + '" lleva al dominio externo "' + loginExterno.host + '" en lugar de ' + (senderRoot || 'la entidad oficial') + '.',
          'enlaces');
      }
    }

    // 9i. Cuenta institucional/corporativa comprometida (usuario personal/estudiantil usado para engaño o haciéndose pasar por área oficial)
    if (!esNotifDesarrollo && dominio && !PROVEEDORES_GRATUITOS.includes(dominio)) {
      const esDominioInstitucional = cuentaInst.esDominioInstitucional || plataformaOficial;
      const nombreNorm = normalizar(nombre);
      const areaDetectada = NOMBRES_AREA_OFICIAL.find(function (a) {
        return nombreNorm && new RegExp('(^|[^a-z0-9])' + escaparRegex(a) + '([^a-z0-9]|$)').test(nombreNorm);
      });
      const userNorm = userNormGlobal;
      const comparteConNombre = palabras(nombre).some(function (p) {
        return p.length >= 4 && userNorm.includes(p);
      });
      const tieneDigitosPersonales = /[a-z]+\d+|\d+[a-z]+/i.test(userNorm);

      if (esDominioInstitucional && areaDetectada && (hablaDeAccesoOCuenta || urgencia.length > 0 || htmlSig.isBcc)) {
        const pareceUsuarioPersonal = !esAliasSistema && !comparteConNombre && (tieneDigitosPersonales || hablaDeAccesoOCuenta);
        if (pareceUsuarioPersonal) {
          sumar('CUENTA_COMPROMETIDA',
            'Posible cuenta institucional comprometida: se presenta como "' + nombre + '" pero el remitente es la cuenta personal "' + email + '" enviando una alerta de cuenta.',
            'identidad');
        }
      } else if (esCuentaPersonalInstitucional) {
        const tieneCeboPeligroso = !!(
          (hablaDeAccesoOCuenta && (linksData.enlaceOculto || linksData.reporte.some(function (lr) { return lr.status === 'danger'; }))) ||
          (sensibles.length > 0 && (linksData.enlaceOculto || premios.length > 0 || bec.length > 0)) ||
          (premios.length > 0 && (linksData.enlaceOculto || htmlSig.isBcc))
        );
        if (tieneCeboPeligroso) {
          sumar('CUENTA_COMPROMETIDA',
            'Posible cuenta estudiantil o personal comprometida: aunque el dominio @' + dominio + ' es oficial, la cuenta "' + email + '" presenta comportamiento de phishing (cebo, enlace oculto o solicitud de datos sensibles).',
            'identidad');
        }
      }
    }

    // 9j. Envío masivo en copia oculta (BCC) junto con aviso de cuenta bloqueada o urgencia.
    // Excluye comunicados rutinarios de cuentas de rol oficiales verificadas (ej. comunicacion@espe.edu.ec a lista institucional)
    // siempre que NO hablen de cuenta bloqueada/credenciales ni traigan enlaces/adjuntos maliciosos.
    const hayAlertaTecnicaPreBcc = reasons.length > 0;
    const bccEsComunicadoOficial = esCuentaRolOficial && !hablaDeAccesoOCuenta && !sensibles.length && !hayAlertaTecnicaPreBcc;
    if (htmlSig.isBcc && !esNotifDesarrollo && !bccEsComunicadoOficial && (hablaDeAccesoOCuenta || urgencia.length > 0 || sensibles.length > 0)) {
      sumar('ENVIO_BCC_ALERTA',
        'El mensaje fue enviado en copia oculta masiva (BCC) junto con un aviso de bloqueo o urgencia, patrón típico de campañas de phishing.',
        'identidad');
    }

    // 10. Adjuntos peligrosos
    if (adjData.critico) {
      sumar('ADJUNTO_CRITICO',
        'Adjunto peligroso "' + adjData.critico.nombre + '": ' + adjData.critico.nota,
        'adjuntos');
    } else if (adjData.sospechoso) {
      sumar('ADJUNTO_SOSPECHOSO',
        'Adjunto comprimido sospechoso "' + adjData.sospechoso.nombre + '" en un mensaje que presiona o pide pagos.',
        'adjuntos');
    }

    // Señales técnicas verificables (independientes de palabras clave en el texto)
    const hayAlertaTecnica = reasons.length > 0;

    // 11. Urgencia / coerción
    // En plataformas oficiales verificadas sin alertas técnicas ni avisos de cuenta bloqueada,
    // evitamos falsos positivos solo por palabras administrativas.
    if (urgencia.length && !esNotifDesarrollo && !(esCuentaRolOficial && !hayAlertaTecnica && !hablaDeAccesoOCuenta && !sensibles.length) && (!plataformaOficial || hayAlertaTecnica || hablaDeAccesoOCuenta)) {
      sumar('URGENCIA',
        'Usa presión o urgencia para que actúes sin verificar: ' + listar(urgencia.slice(0, 4)) + '.',
        'contenido');
    }

    // 12. Datos sensibles o dinero
    // En plataformas oficiales verificadas (ej. MathWorks restableciendo contraseña o GitHub PR con OTP)
    // sin alertas técnicas de enlaces/Reply-To/adjuntos/cuenta comprometida, solo alertamos si pide responder explícitamente con la clave.
    if (sensibles.length && !esNotifDesarrollo) {
      if (!plataformaOficial || hayAlertaTecnica) {
        sumar('DATOS_SENSIBLES',
          'Solicita contraseñas, datos sensibles o dinero: ' + listar(sensibles.slice(0, 4)) + '.',
          'contenido');
      } else if (/(resp[oó]ndeme|env[ií]ame|comparte|ind[ií]came)\s+(tu\s+|su\s+)?(usuario y )?(contrase[nñ]a|clave|cvv)/i.test(textoCompleto)) {
        sumar('DATOS_SENSIBLES',
          'Pide enviar o responder con tu contraseña por correo. Ninguna entidad legítima te pedirá tu clave por correo.',
          'contenido');
      }
    }

    // 13. Premios falsos o sextorsión/cripto
    if (premios.length && !esNotifDesarrollo) {
      sumar('PREMIO_O_EXTORSION',
        'Patrón frecuente de estafa de premios, becas falsas o extorsión: ' + listar(premios.slice(0, 3)) + '.',
        'contenido');
    }

    // 13b. Ingeniería social BEC (fraude de autoridad, secreto, cambio a WhatsApp, gift cards)
    if (bec.length && !esNotifDesarrollo) {
      const reglaBec = bec.length >= 2 ? 'BEC_MULTIPLE' : 'BEC_INGENIERIA_SOCIAL';
      sumar(reglaBec,
        'Patrón clásico de fraude BEC / ingeniería social (' + listar(bec.slice(0, 3)) + '): busca sacarte de canales oficiales o forzar transferencias/tarjetas.',
        'contenido');
    }

    // 14. Prompt Injection detectado en el texto del correo
    const promptInj = PATRONES_PROMPT_INJECTION.some(function (rx) { return rx.test(textoCompleto); });
    if (promptInj) {
      sumar('PROMPT_INJECTION',
        'El correo contiene instrucciones ocultas intentando engañar a la inteligencia artificial.',
        'seguridad');
    }

    const score = Math.min(puntaje, PUNTAJE_MAXIMO);
    const level = nivelDe(score, sensitivity);
    const xaiPillars = calcularPilaresXAI(reasons);
    const nistCueTip = sugerirTipNIST(xaiPillars, level);
    const firstTimeSender = !!(senderHist && senderHist.count === 0 && !plataformaOficial && !oficialOrg);

    return {
      score: score,
      scoreBruto: puntaje,
      level: level,
      trusted: false,
      blocked: estaBloqueado,
      plataformaOficial: plataformaOficial,
      trustedDbInfo: trustedDbInfo,
      hayAlertaTecnica: hayAlertaTecnica,
      esNotifDesarrollo: esNotifDesarrollo,
      esCuentaRolOficial: esCuentaRolOficial,
      esCuentaPersonalInstitucional: esCuentaPersonalInstitucional,
      xaiPillars: xaiPillars,
      nistCueTip: nistCueTip,
      trackers: trackers,
      firstTimeSender: firstTimeSender,
      senderSeenCount: senderHist ? (senderHist.count || 0) : 0,
      reasons: reasons,
      email: email,
      replyTo: replyTo,
      dominio: dominio,
      oficial: oficialOrg,
      org: org,
      sensitivity: sensitivity,
      linksReport: linksData.reporte,
      attachmentsReport: adjData.reporte
    };
  }

  function calcularPilaresXAI(reasons) {
    const p = { identidad: 0, enlacesHtml: 0, psicologia: 0, ia: 0 };
    (reasons || []).forEach(function (r) {
      const c = r.categoria || 'general';
      if (c === 'ia') p.ia += r.puntos;
      else if (c === 'identidad' || c === 'remitente' || c === 'suplantacion') p.identidad += r.puntos;
      else if (c === 'enlaces' || c === 'adjuntos') p.enlacesHtml += r.puntos;
      else p.psicologia += r.puntos;
    });
    return p;
  }

  function sugerirTipNIST(pillars, level) {
    if (level === 'verde') return '';
    const orden = [
      ['identidad', pillars.identidad],
      ['enlacesHtml', pillars.enlacesHtml],
      ['psicologia', pillars.psicologia],
      ['ia', pillars.ia]
    ].sort(function (a, b) { return b[1] - a[1]; });
    const top = orden[0] && orden[0][1] > 0 ? orden[0][0] : 'psicologia';
    return NIST_TIPS[top] || '';
  }

  /**
   * Combina el resultado con la reputación en vivo del dominio (ICANN RDAP + Google DNS SPF/DMARC + Tranco).
   */
  function combinarConReputacion(resultado, rep) {
    const out = Object.assign({}, resultado, {
      reasons: resultado.reasons.slice(),
      domainRep: rep || null
    });
    if (resultado.trusted || !rep || !rep.ok) return out;

    let extra = 0;
    // Dominio recién registrado (< 30 días): señal crítica en literatura anti-phishing
    if (typeof rep.ageDays === 'number' && rep.ageDays >= 0 && rep.ageDays < 30 && !resultado.plataformaOficial) {
      extra += PUNTOS.DOMINIO_RECIEN_CREADO;
      out.reasons.push({
        regla: 'DOMINIO_RECIEN_CREADO',
        puntos: PUNTOS.DOMINIO_RECIEN_CREADO,
        texto: 'El dominio "' + rep.rootDomain + '" fue registrado hace apenas ' + rep.ageDays + ' día(s) (típico de campañas de phishing descartables).',
        categoria: 'identidad'
      });
    } else if (typeof rep.ageDays === 'number' && rep.ageDays >= 30 && rep.ageDays < 90 && !resultado.plataformaOficial && resultado.score > 0) {
      extra += PUNTOS.DOMINIO_JOVEN;
      out.reasons.push({
        regla: 'DOMINIO_JOVEN',
        puntos: PUNTOS.DOMINIO_JOVEN,
        texto: 'El dominio "' + rep.rootDomain + '" es muy reciente (' + rep.ageDays + ' días de antigüedad).',
        categoria: 'identidad'
      });
    }

    // Sin SPF ni DMARC en un dominio desconocido que ya presenta otras señales sospechosas
    if (rep.dnsChecked && !rep.hasSpf && !rep.hasDmarc && !resultado.plataformaOficial && resultado.score > 0) {
      extra += PUNTOS.SIN_SPF_DMARC;
      out.reasons.push({
        regla: 'SIN_SPF_DMARC',
        puntos: PUNTOS.SIN_SPF_DMARC,
        texto: 'El dominio "' + rep.rootDomain + '" carece de registros DNS de seguridad SPF y DMARC.',
        categoria: 'identidad'
      });
    }

    if (extra > 0) {
      out.scoreBruto = resultado.scoreBruto + extra;
      out.score = Math.min(out.scoreBruto, PUNTAJE_MAXIMO);
      out.level = nivelDe(out.score, resultado.sensitivity);
      out.xaiPillars = calcularPilaresXAI(out.reasons);
      out.nistCueTip = sugerirTipNIST(out.xaiPillars, out.level);
    }
    return out;
  }

  // Reglas técnicas/críticas que la IA JAMÁS puede rebajar (protege contra prompt injection)
  const REGLAS_CRITICAS = new Set([
    'BLOQUEADO', 'FORMULARIO_INCRUSTADO', 'ADJUNTO_CRITICO', 'SUPLANTACION_MARCA',
    'DOMINIO_PARECIDO', 'ENLACE_LOGIN_EXTERNO', 'HOSTING_O_FORM_ABUSO',
    'PROMPT_INJECTION', 'NOMBRE_ORG', 'PUNYCODE_HOMOGRAFO', 'REPLY_TO_DISTINTO',
    'OFUSCACION_HTML', 'SUBDOMINIO_TRAMPA', 'BEC_MULTIPLE', 'BEC_INGENIERIA_SOCIAL',
    'AUTENTICACION_FALLIDA', 'CUENTA_COMPROMETIDA', 'DOMINIO_RECIEN_CREADO',
    'ENLACE_ENGANOSO', 'REDIRECCION_ABIERTA'
  ]);

  /**
   * Combina el análisis heurístico con el veredicto de NVIDIA NIM.
   * Regla de seguridad inviolable: la IA JAMÁS puede rebajar una alerta crítica/técnica
   * (protege contra prompt injection). Solo puede limpiar alertas puramente contextuales/blandas
   * cuando la IA confirma con alta confianza (>= 85%) que el correo es seguro.
   */
  function combinarConIA(resultado, ia) {
    const combinado = Object.assign({}, resultado, {
      reasons: resultado.reasons.slice(),
      ia: ia || null
    });
    if (resultado.trusted || !ia || ia.estado !== 'listo') return combinado;

    if (ia.veredicto === 'seguro') {
      const tieneCritica = (resultado.reasons || []).some(function (r) { return REGLAS_CRITICAS.has(r.regla); });
      if (!tieneCritica && !resultado.blocked && ia.confianza >= 85 && resultado.score > 0) {
        combinado.scoreBruto = Math.min(resultado.scoreBruto, 15);
        combinado.score = Math.min(resultado.score, 15);
        combinado.level = nivelDe(combinado.score, resultado.sensitivity);
        combinado.xaiPillars = calcularPilaresXAI(combinado.reasons);
        combinado.nistCueTip = '';
      }
      return combinado;
    }

    let puntos = 0;
    if (ia.veredicto === 'phishing') {
      puntos = ia.confianza >= 85 ? PUNTOS.IA_PHISHING_ALTA : ia.confianza >= 60 ? PUNTOS.IA_PHISHING : PUNTOS.IA_SOSPECHOSO;
    } else if (ia.veredicto === 'sospechoso') {
      puntos = ia.confianza >= 60 ? PUNTOS.IA_SOSPECHOSO : PUNTOS.IA_DUDA;
    }
    if (!puntos) return combinado;

    // Protección contra falsos positivos de la IA únicamente en notificaciones técnicas de desarrollo (PRs/commits/CI)
    // sin señales técnicas; en cualquier otro correo (incluso de dominios oficiales comprometidos), la IA conserva todo su peso dinámico.
    if (resultado.esNotifDesarrollo && !resultado.hayAlertaTecnica) {
      return combinado;
    }

    const etiqueta = ia.veredicto === 'phishing' ? 'Phishing detectado por IA' : 'Correo sospechoso según IA';
    combinado.reasons.push({
      regla: 'IA',
      puntos: puntos,
      texto: etiqueta + ' (' + ia.confianza + '% de confianza)' + (ia.suplanta_a ? ' · posible suplantación de ' + ia.suplanta_a : '') + '.',
      categoria: 'ia',
      ia: true
    });

    combinado.scoreBruto = resultado.scoreBruto + puntos;
    combinado.score = Math.min(combinado.scoreBruto, PUNTAJE_MAXIMO);
    combinado.level = nivelDe(combinado.score, resultado.sensitivity);
    combinado.xaiPillars = calcularPilaresXAI(combinado.reasons);
    combinado.nistCueTip = sugerirTipNIST(combinado.xaiPillars, combinado.level);
    return combinado;
  }

  const api = {
    analyzeEmail: analyzeEmail,
    combinarConReputacion: combinarConReputacion,
    combinarConIA: combinarConIA,
    normalizar: normalizar,
    shannonEntropy: shannonEntropy,
    dominioRaiz: dominioRaiz,
    buscarEnBaseConfiable: buscarEnBaseConfiable,
    levenshtein: levenshtein,
    urlReal: urlReal,
    esDominioOficial: esDominioOficial,
    esDominioParecido: esDominioParecido,
    esPlataformaOficial: esPlataformaOficial,
    clasificarCuentaInstitucional: clasificarCuentaInstitucional,
    dominioDeEmail: dominioDeEmail,
    nivelDe: nivelDe,
    PUNTOS: PUNTOS,
    UMBRALES: UMBRALES
  };

  global.SpyFoxAnalyzer = api;
  global.analyzeEmail = analyzeEmail;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : self);
