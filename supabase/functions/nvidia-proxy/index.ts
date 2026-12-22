// SpyFox 2.0 · Supabase Edge Function: nvidia-proxy
// Proxy seguro para NVIDIA NIM que mantiene NVIDIA_API_KEY oculta en el servidor.
// La extensión Chrome llama a este endpoint sin incluir claves privadas en el .zip.

const NVIDIA_CHAT_URL = 'https://integrate.api.nvidia.com/v1/chat/completions';
const NVIDIA_MODELS_URL = 'https://integrate.api.nvidia.com/v1/models';

const ALLOWED_MODELS = new Set([
  'nvidia/nemotron-3.5-lightning-30b-a3b',
  'nvidia/nemotron-3.5-super-vl-120b-a12b',
  'qwen/qwen4-35b-a3b',
]);

const MAX_BODY_BYTES = 120_000;
const MAX_TOKENS_CAP = 1800;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQ = 60;

// Rate limit ligero en memoria por IP (protege la cuota frente a ráfagas)
const rateBuckets = new Map<string, number[]>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();
  const prev = (rateBuckets.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  if (prev.length >= RATE_LIMIT_MAX_REQ) {
    rateBuckets.set(ip, prev);
    return true;
  }
  prev.push(now);
  rateBuckets.set(ip, prev);
  if (rateBuckets.size > 2000) {
    const oldest = rateBuckets.keys().next().value;
    if (oldest) rateBuckets.delete(oldest);
  }
  return false;
}

function buildCorsHeaders(req: Request): HeadersInit {
  const origin = req.headers.get('origin') || '*';
  const allowedOrigin =
    origin.startsWith('chrome-extension://') ||
    origin.startsWith('moz-extension://') ||
    origin.startsWith('extension://') ||
    origin === 'https://mail.google.com' ||
    origin.startsWith('https://outlook.')
      ? origin
      : '*';
  return {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Client-Info, Apikey',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}

function jsonResponse(body: unknown, status: number, req: Request): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...buildCorsHeaders(req),
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: buildCorsHeaders(req) });
  }

  const apiKey = (Deno.env.get('NVIDIA_API_KEY') || '').trim();
  if (!apiKey) {
    return jsonResponse(
      { error: 'Servidor SpyFox sin NVIDIA_API_KEY configurada.' },
      500,
      req,
    );
  }

  const clientIp =
    (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    req.headers.get('cf-connecting-ip') ||
    'unknown';

  if (isRateLimited(clientIp)) {
    return jsonResponse(
      { error: 'Demasiadas solicitudes. Espera unos segundos e intenta nuevamente.' },
      429,
      req,
    );
  }

  // Health check: GET /functions/v1/nvidia-proxy
  if (req.method === 'GET') {
    const start = Date.now();
    try {
      const r = await fetch(NVIDIA_MODELS_URL, {
        method: 'GET',
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      const latencyMs = Date.now() - start;
      if (!r.ok) {
        return jsonResponse(
          { ok: false, status: r.status, error: `NVIDIA respondió HTTP ${r.status}` },
          r.status,
          req,
        );
      }
      const data = await r.json();
      const total = Array.isArray(data?.data) ? data.data.length : 0;
      return jsonResponse(
        {
          ok: true,
          provider: 'nvidia-nim-proxy',
          modelCount: total,
          allowedModels: Array.from(ALLOWED_MODELS),
          latencyMs,
        },
        200,
        req,
      );
    } catch (_) {
      return jsonResponse(
        { ok: false, error: 'No se pudo conectar con NVIDIA NIM desde el servidor.' },
        502,
        req,
      );
    }
  }

  // Proxy de inferencia: POST /functions/v1/nvidia-proxy
  if (req.method !== 'POST') {
    return jsonResponse({ error: 'Método no permitido.' }, 405, req);
  }

  const rawText = await req.text();
  if (!rawText || rawText.length > MAX_BODY_BYTES) {
    return jsonResponse({ error: 'Solicitud vacía o demasiado grande.' }, 413, req);
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawText);
  } catch (_) {
    return jsonResponse({ error: 'JSON inválido.' }, 400, req);
  }

  const model = typeof body.model === 'string' && ALLOWED_MODELS.has(body.model)
    ? body.model
    : 'nvidia/nemotron-3.5-lightning-30b-a3b';

  if (!Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 24) {
    return jsonResponse({ error: 'Campo "messages" inválido.' }, 400, req);
  }

  const maxTokens = Math.max(
    64,
    Math.min(MAX_TOKENS_CAP, Math.round(Number(body.max_tokens) || 650)),
  );
  const temperature =
    typeof body.temperature === 'number'
      ? Math.max(0, Math.min(1, body.temperature))
      : 0.15;

  const payload = {
    model,
    messages: body.messages,
    temperature,
    max_tokens: maxTokens,
    top_p: typeof body.top_p === 'number' ? Math.max(0.1, Math.min(1, body.top_p)) : 0.9,
    stream: false,
    chat_template_kwargs: { enable_thinking: false },
  };

  try {
    const upstream = await fetch(NVIDIA_CHAT_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    });

    const respText = await upstream.text();
    return new Response(respText, {
      status: upstream.status,
      headers: {
        ...buildCorsHeaders(req),
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  } catch (_) {
    return jsonResponse(
      { error: 'Error al comunicarse con NVIDIA NIM desde el backend.' },
      502,
      req,
    );
  }
});
