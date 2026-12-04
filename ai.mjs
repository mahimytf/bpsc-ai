// BPSC AI proxy — Netlify Function (free plan).
// Keeps the Gemini API key on the server (Netlify env var GEMINI_API_KEY),
// only answers signed-in BPSC app users (verifies Firebase ID token),
// streams the answer back as SSE: data: {"delta":"..."} ... data: [DONE]
const PROJECT_ID = 'bpsc-57e33';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
// Gemini model list is read live from Google (old models get retired for new keys).
let GEMINI_MODELS = [];
let gmCache = { at: 0 };
const PREFERRED = ['gemini-3.5-flash-lite', 'gemini-3.5-flash', 'gemini-3-flash', 'gemini-flash-latest', 'gemini-flash-lite-latest'];
async function loadGeminiModels(key) {
  if (GEMINI_MODELS.length && Date.now() - gmCache.at < 3600e3) return GEMINI_MODELS;
  try {
    const r = await fetch('https://generativelanguage.googleapis.com/v1beta/models?pageSize=200', { headers: { 'x-goog-api-key': key }, signal: AbortSignal.timeout(8000) });
    const j = await r.json();
    const names = (j.models || [])
      .filter(m => (m.supportedGenerationMethods || []).includes('generateContent'))
      .map(m => m.name.replace(/^models\//, ''))
      .filter(n => /^gemini-/.test(n) && !/^gemini-[12][.]/.test(n) && !/(embedding|image|tts|audio|live|vision|robotics|computer|transcribe|banana|customtools)/.test(n));
    if (names.length) { GEMINI_MODELS = names; gmCache.at = Date.now(); }
  } catch {}
  return GEMINI_MODELS;
}
function geminiDefault() {
  for (const p of PREFERRED) if (GEMINI_MODELS.includes(p)) return p;
  return GEMINI_MODELS.find(n => /flash/.test(n)) || GEMINI_MODELS[0] || 'gemini-3.5-flash-lite';
}
const GROQ_MODELS = ['llama-3.3-70b-versatile', 'llama-3.1-8b-instant'];
// OpenRouter: any model id ending in ':free' (free models change often), e.g. 'openrouter/meta-llama/llama-3.3-70b-instruct:free'
const ALLOWED_MODELS = GEMINI_MODELS;

const PER_USER_PER_MIN = 12; // simple per-isolate rate limit
const hits = new Map();
let jwksCache = { keys: null, at: 0 };

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '86400',
};
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });

function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
async function getKeys() {
  if (jwksCache.keys && Date.now() - jwksCache.at < 3600e3) return jwksCache.keys;
  const r = await fetch(JWKS_URL);
  const j = await r.json();
  jwksCache = { keys: j.keys, at: Date.now() };
  return j.keys;
}
async function verifyFirebaseToken(token) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) throw new Error('bad token');
  const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
  if (header.alg !== 'RS256') throw new Error('bad alg');
  const keys = await getKeys();
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error('unknown key');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1]));
  if (!ok) throw new Error('bad signature');
  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== PROJECT_ID) throw new Error('bad aud');
  if (payload.iss !== 'https://securetoken.google.com/' + PROJECT_ID) throw new Error('bad iss');
  if (!payload.exp || payload.exp < now - 60) throw new Error('expired');
  if (!payload.sub) throw new Error('no sub');
  return payload;
}
function rateLimited(uid) {
  const now = Date.now();
  const arr = (hits.get(uid) || []).filter(t => now - t < 60e3);
  arr.push(now);
  hits.set(uid, arr);
  return arr.length > PER_USER_PER_MIN;
}


export default async (request) => {
  const ge = (k) => (globalThis.Netlify && Netlify.env.get(k)) || process.env[k];
  const env = { GEMINI_API_KEY: ge('GEMINI_API_KEY'), GROQ_API_KEY: ge('BPSC_GROQ_KEY'), OPENROUTER_API_KEY: ge('BPSC_OPENROUTER_KEY') };
  if (env.GEMINI_API_KEY) await loadGeminiModels(env.GEMINI_API_KEY);
  const available = [
    ...(env.GEMINI_API_KEY ? GEMINI_MODELS : []),
    ...(env.GROQ_API_KEY ? GROQ_MODELS.map(m => 'groq/' + m) : []),
    ...(env.OPENROUTER_API_KEY ? ['openrouter/*:free'] : []),
  ];

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (request.method === 'GET') return json({ ok: true, service: 'BPSC AI', default: geminiDefault(), models: available, providers: { gemini: !!env.GEMINI_API_KEY, groq: !!env.GROQ_API_KEY, openrouter: !!env.OPENROUTER_API_KEY }, configured: available.length > 0 });
    if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
    if (!available.length) return json({ error: 'No AI provider key is set on the server.' }, 500);

    let user;
    try {
      user = await verifyFirebaseToken((request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, ''));
    } catch (e) {
      return json({ error: 'Please sign in to the BPSC app first.' }, 401);
    }
    if (rateLimited(user.sub)) return json({ error: 'Too many messages — please wait a minute.' }, 429);

    let body;
    try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
    const req = String(body.model || '');
    let provider = 'gemini', model = geminiDefault();
    if (req.startsWith('groq/') && GROQ_MODELS.includes(req.slice(5))) { provider = 'groq'; model = req.slice(5); }
    else if (req.startsWith('openrouter/') && req.endsWith(':free') && /^[\w.\-\/:]+$/.test(req)) { provider = 'openrouter'; model = req.slice(11); }
    else if (GEMINI_MODELS.includes(req)) model = req;
    const keyFor = { gemini: env.GEMINI_API_KEY, groq: env.GROQ_API_KEY, openrouter: env.OPENROUTER_API_KEY }[provider];
    if (!keyFor) return json({ error: 'This AI model is not set up on the server yet.' }, 400);
    const msgs = Array.isArray(body.messages) ? body.messages.slice(-30) : [];
    const contents = msgs
      .filter(m => m && typeof m.content === 'string' && m.content.trim())
      .map(m => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content.slice(0, 12000) }] }));
    if (!contents.length) return json({ error: 'Empty message' }, 400);
    const system = typeof body.system === 'string' ? body.system.slice(0, 20000) : '';
    const stream = body.stream !== false;

    if (provider !== 'gemini') return openaiCompat(provider, keyFor, model, system, msgs, stream);
    const url = 'https://generativelanguage.googleapis.com/v1beta/models/' + model +
      (stream ? ':streamGenerateContent?alt=sse' : ':generateContent');
    const g = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': env.GEMINI_API_KEY },
      body: JSON.stringify({
        contents,
        systemInstruction: system ? { parts: [{ text: system }] } : undefined,
        generationConfig: { temperature: 0.8, maxOutputTokens: 2048 },
      }),
    });
    if (!g.ok) {
      const t = await g.text();
      let msg = 'AI service error (' + g.status + ')';
      if (g.status === 429) msg = 'The free AI limit is reached for now — please try again later.';
      try { const e = JSON.parse(t); if (e.error && e.error.message && g.status !== 429) msg = e.error.message; } catch {}
      return json({ error: msg }, g.status === 429 ? 429 : 502);
    }
    if (!stream) {
      const j = await g.json();
      const text = (((j.candidates || [])[0] || {}).content || {}).parts?.map(p => p.text || '').join('') || '';
      return json({ text, model });
    }

    const { readable, writable } = new TransformStream();
    const writer = writable.getWriter();
    const enc = new TextEncoder();
    (async () => {
      const reader = g.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i).trim();
            buf = buf.slice(i + 1);
            if (!line.startsWith('data:')) continue;
            try {
              const j = JSON.parse(line.slice(5).trim());
              const text = (((j.candidates || [])[0] || {}).content || {}).parts?.map(p => p.text || '').join('') || '';
              if (text) await writer.write(enc.encode('data: ' + JSON.stringify({ delta: text }) + '\n\n'));
            } catch {}
          }
        }
      } catch (e) {
        await writer.write(enc.encode('data: ' + JSON.stringify({ error: 'Connection interrupted' }) + '\n\n'));
      }
      await writer.write(enc.encode('data: [DONE]\n\n'));
      await writer.close();
    })();
    return new Response(readable, {
      headers: { ...CORS, 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' },
    });
};

async function openaiCompat(provider, key, model, system, msgs, stream) {
  const base = provider === 'groq' ? 'https://api.groq.com/openai/v1/chat/completions' : 'https://openrouter.ai/api/v1/chat/completions';
  const messages = [];
  if (system) messages.push({ role: 'system', content: system });
  for (const m of msgs) if (m && typeof m.content === 'string' && m.content.trim())
    messages.push({ role: m.role === 'assistant' ? 'assistant' : 'user', content: m.content.slice(0, 12000) });
  const headers = { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key };
  if (provider === 'openrouter') { headers['HTTP-Referer'] = 'https://github.com/mahimytf/bpsc-app'; headers['X-Title'] = 'BPSC AI'; }
  const g = await fetch(base, { method: 'POST', headers, body: JSON.stringify({ model, messages, stream, temperature: 0.8, max_tokens: 2048 }) });
  if (!g.ok) {
    const t = await g.text();
    let msg = 'AI service error (' + g.status + ')';
    if (g.status === 429) msg = 'The free AI limit is reached for now — please try again later.';
    else if (g.status === 401 || g.status === 403) msg = 'The AI key on the server is invalid.';
    else { try { const e = JSON.parse(t); if (e.error && e.error.message) msg = e.error.message; } catch {} }
    return json({ error: msg }, g.status === 429 ? 429 : 502);
  }
  if (!stream) { const j = await g.json(); return json({ text: j.choices?.[0]?.message?.content || '', model }); }
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter(); const enc = new TextEncoder();
  (async () => {
    const reader = g.body.getReader(); const dec = new TextDecoder(); let buf = '';
    try {
      while (true) {
        const { done, value } = await reader.read(); if (done) break;
        buf += dec.decode(value, { stream: true }); let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
          if (!line.startsWith('data:')) continue;
          const d = line.slice(5).trim(); if (d === '[DONE]') continue;
          try { const t = JSON.parse(d).choices?.[0]?.delta?.content; if (t) await writer.write(enc.encode('data: ' + JSON.stringify({ delta: t }) + '\n\n')); } catch {}
        }
      }
    } catch (e) { await writer.write(enc.encode('data: ' + JSON.stringify({ error: 'Connection interrupted' }) + '\n\n')); }
    await writer.write(enc.encode('data: [DONE]\n\n')); await writer.close();
  })();
  return new Response(readable, { headers: { ...CORS, 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' } });
}

export const config = { path: '/api/ai' };
