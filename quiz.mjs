// BPSC quiz scoring — Netlify Function. The server, not the phone, scores a quiz.
// POST /api/quiz  {quizId, answers:[int,...]}  with Authorization: Bearer <Firebase ID token>
// Uses a Firebase service account (Netlify secret env FIREBASE_SERVICE_ACCOUNT = the JSON)
// to read quizKeys and write quizAttempts/<quizId>_<studentId> exactly once.
import crypto from 'node:crypto';
const PROJECT_ID = 'bpsc-57e33';
const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const FS = 'https://firestore.googleapis.com/v1/projects/' + PROJECT_ID + '/databases/(default)/documents/';
let jwksCache = { keys: null, at: 0 };
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '86400' };
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'Content-Type': 'application/json' } });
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

let sa = null, tokCache = { t: null, exp: 0 };
function serviceAccount() {
  if (sa) return sa;
  const raw = (globalThis.Netlify && Netlify.env.get('FIREBASE_SERVICE_ACCOUNT')) || process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) return null;
  try { sa = JSON.parse(raw); } catch { return null; }
  return sa && sa.private_key && sa.client_email ? sa : null;
}
const b64u = (b) => Buffer.from(b).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
async function adminToken() {
  if (tokCache.t && Date.now() < tokCache.exp - 60e3) return tokCache.t;
  const s = serviceAccount(); const now = Math.floor(Date.now() / 1000);
  const unsigned = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + b64u(JSON.stringify({
    iss: s.client_email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const sig = crypto.createSign('RSA-SHA256').update(unsigned).sign(s.private_key);
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + unsigned + '.' + b64u(sig) });
  const j = await r.json(); if (!j.access_token) throw new Error('server login failed');
  tokCache = { t: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return tokCache.t;
}
function val(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue; if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue; if ('booleanValue' in v) return v.booleanValue;
  if ('nullValue' in v) return null; if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(val);
  if ('mapValue' in v) { const o = {}; for (const [k, x] of Object.entries(v.mapValue.fields || {})) o[k] = val(x); return o; }
  return null;
}
async function getDoc(path, tok) {
  const r = await fetch(FS + path, { headers: { Authorization: 'Bearer ' + tok } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('read ' + r.status);
  const j = await r.json(); const o = {}; for (const [k, x] of Object.entries(j.fields || {})) o[k] = val(x); return o;
}
const S = (x) => ({ stringValue: String(x == null ? '' : x).slice(0, 200) });
const I = (x) => ({ integerValue: String(Math.round(Number(x) || 0)) });
function keyIndex(k) {
  if (typeof k === 'number') return k;
  const s = String(k == null ? '' : k).trim().toUpperCase();
  if (/^[A-F]$/.test(s)) return s.charCodeAt(0) - 65;
  const n = Number(s); return Number.isFinite(n) ? n : -1;
}

export default async (request) => {
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (request.method === 'GET') return json({ ok: true, service: 'BPSC quiz scoring', configured: !!serviceAccount() });
  if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405);
  if (!serviceAccount()) return json({ error: 'Quiz scoring is not set up on the server yet.' }, 503);
  let user;
  try { user = await verifyFirebaseToken((request.headers.get('authorization') || '').replace(/^Bearer\s+/i, '')); }
  catch { return json({ error: 'Please sign in to the BPSC app first.' }, 401); }
  let body; try { body = await request.json(); } catch { return json({ error: 'Bad request' }, 400); }
  const quizId = String(body.quizId || '');
  if (!/^[A-Za-z0-9_-]{1,120}$/.test(quizId)) return json({ error: 'Bad quiz id' }, 400);
  if (!Array.isArray(body.answers) || body.answers.length > 300) return json({ error: 'Bad answers' }, 400);
  try {
    const tok = await adminToken();
    let sid = '';
    const m = /^([^@]+)@students\.bpsc\.app$/i.exec(user.email || '');
    if (m) sid = m[1];
    else { const u = await getDoc('users/' + encodeURIComponent(user.sub), tok); if (u && u.role === 'student' && u.studentId) sid = String(u.studentId); }
    if (!sid) return json({ error: 'Only student accounts can submit a quiz.' }, 403);
    const quiz = await getDoc('quizzes/' + encodeURIComponent(quizId), tok);
    if (!quiz) return json({ error: 'This quiz no longer exists.' }, 404);
    const qs = Array.isArray(quiz.questions) ? quiz.questions : [];
    const total = qs.length;
    let key = await getDoc('quizKeys/' + encodeURIComponent(quizId), tok);
    let answersKey = key && Array.isArray(key.answers) ? key.answers : qs.map(q => q && (q.correct ?? q.answer));
    const given = body.answers.slice(0, total).map(x => Math.round(Number(x)));
    while (given.length < total) given.push(-1);
    let score = 0;
    for (let i = 0; i < total; i++) if (given[i] >= 0 && given[i] === keyIndex(answersKey[i])) score++;
    const st = (await getDoc('students/' + encodeURIComponent(sid), tok)) || {};
    const at = Date.now();
    const fields = {
      quizId: S(quizId), quizTitle: S(quiz.title), studentId: S(sid),
      studentName: S(st.name || body.studentName || ''), roll: S(st.roll ?? body.roll ?? ''),
      className: S(quiz.className || st.className || st.class || ''), subject: S(quiz.subject || ''),
      score: I(score), total: I(total), at: I(at), verified: { booleanValue: true },
      answers: { arrayValue: { values: given.map(I) } },
    };
    const docId = encodeURIComponent(quizId + '_' + sid);
    const w = await fetch(FS + 'quizAttempts/' + docId + '?currentDocument.exists=false', {
      method: 'PATCH', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: JSON.stringify({ fields }) });
    if (w.status === 400 || w.status === 409 || w.status === 412) {
      const ex = await getDoc('quizAttempts/' + docId, tok);
      if (ex) return json({ already: true, score: ex.score, total: ex.total, answers: ex.answers, at: ex.at }, 409);
    }
    if (!w.ok) return json({ error: 'Could not save the attempt (' + w.status + ').' }, 502);
    return json({ ok: true, score, total, answers: given, at, verified: true });
  } catch (e) { return json({ error: 'Quiz server error: ' + (e.message || e) }, 502); }
};
export const config = { path: '/api/quiz' };
