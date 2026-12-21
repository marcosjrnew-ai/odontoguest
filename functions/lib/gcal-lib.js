// Apoio da sincronização com o Google Agenda (servidor).
// Guarda o refresh_token de cada profissional numa coleção de RAIZ do Firestore
// (gcalTokens/{email}) que as regras negam ao cliente — só estas Functions lêem,
// usando a conta de serviço. O navegador nunca vê esse token.
// Segredos no Cloudflare Pages: GCAL_CLIENT_ID, GCAL_CLIENT_SECRET (já existem
// FIREBASE_CLIENT_EMAIL e FIREBASE_PRIVATE_KEY).

export const PROJECT_ID = 'odontoguest-app';
export const GCAL_SCOPE = 'https://www.googleapis.com/auth/calendar.events';
export const TZ = 'America/Sao_Paulo';

export const normEmail = e => String(e || '').toLowerCase().trim();
export function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json' } });
}

/* ── base64 / JWT ── */
function b64(bytes) { let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
function unb64(s) { const bin = atob(s); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
export function b64url(bytes) { return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function unb64url(s) { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return unb64(s); }
const b64urlStr = str => b64url(new TextEncoder().encode(str));
function pemToBuf(pem) {
  const b = pem.replace(/-----BEGIN PRIVATE KEY-----/, '').replace(/-----END PRIVATE KEY-----/, '').replace(/\\n/g, '').replace(/\s+/g, '');
  return unb64(b).buffer;
}
async function signJwt(claims, pem) {
  const semAssinar = b64urlStr(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + b64urlStr(JSON.stringify(claims));
  const chave = await crypto.subtle.importKey('pkcs8', pemToBuf(pem), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  return semAssinar + '.' + b64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', chave, new TextEncoder().encode(semAssinar))));
}

/* ── quem está logado: ID token do Firebase (uid = e-mail normalizado) ── */
let _jwks = null, _jwksTs = 0;
export async function verifyIdToken(tok) {
  try {
    const [h, p, s] = String(tok || '').split('.');
    if (!s) return null;
    const head = JSON.parse(new TextDecoder().decode(unb64url(h))), pay = JSON.parse(new TextDecoder().decode(unb64url(p)));
    if (head.alg !== 'RS256') return null;
    const now = Math.floor(Date.now() / 1000);
    if (pay.aud !== PROJECT_ID || pay.iss !== 'https://securetoken.google.com/' + PROJECT_ID || pay.exp < now || pay.iat > now + 60) return null;
    if (!_jwks || Date.now() - _jwksTs > 3600000) {
      const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
      _jwks = (await r.json()).keys || []; _jwksTs = Date.now();
    }
    const jwk = _jwks.find(k => k.kid === head.kid); if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64url(s), new TextEncoder().encode(h + '.' + p));
    return ok && pay.sub ? normEmail(pay.sub) : null;
  } catch (e) { return null; }
}

/* ── Firestore REST com a conta de serviço ── */
export function firestoreStore(env) {
  const base = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/`;
  let tok = null, exp = 0;
  const token = async () => {
    if (tok && Date.now() < exp) return tok;
    const now = Math.floor(Date.now() / 1000);
    const jwt = await signJwt({ iss: env.FIREBASE_CLIENT_EMAIL, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }, env.FIREBASE_PRIVATE_KEY);
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + jwt });
    const j = await r.json(); if (!j.access_token) throw new Error('token de serviço: ' + (j.error_description || j.error || r.status));
    tok = j.access_token; exp = Date.now() + 50 * 60 * 1000; return tok;
  };
  const url = (col, id) => base + col + '/' + encodeURIComponent(id);
  const dec = f => { const o = {}; for (const k in (f || {})) { const v = f[k]; o[k] = 'stringValue' in v ? v.stringValue : 'integerValue' in v ? +v.integerValue : 'booleanValue' in v ? v.booleanValue : null; } return o; };
  return {
    async get(col, id) { const r = await fetch(url(col, id), { headers: { Authorization: 'Bearer ' + await token() } }); if (r.status === 404) return null; if (!r.ok) throw new Error('firestore ' + r.status); return dec((await r.json()).fields); },
    async setStrings(col, id, obj) {
      const q = Object.keys(obj).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&');
      const fields = {}; for (const k in obj) fields[k] = { stringValue: String(obj[k]) };
      const r = await fetch(url(col, id) + '?' + q, { method: 'PATCH', headers: { Authorization: 'Bearer ' + await token(), 'Content-Type': 'application/json' }, body: JSON.stringify({ fields }) });
      if (!r.ok) throw new Error('firestore ' + r.status);
    },
    async del(col, id) { await fetch(url(col, id), { method: 'DELETE', headers: { Authorization: 'Bearer ' + await token() } }); }
  };
}

/* ── state assinado do fluxo OAuth (liga o retorno do Google ao e-mail de quem pediu) ── */
async function hmacKey(env) { return crypto.subtle.importKey('raw', new TextEncoder().encode('og-gcal|' + env.GCAL_CLIENT_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); }
export async function makeState(env, email) {
  const exp = Date.now() + 10 * 60 * 1000;
  const payload = b64urlStr(email) + '.' + exp;
  const sig = b64url(new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(env), new TextEncoder().encode(payload))));
  return payload + '.' + sig;
}
export async function readState(env, state) {
  try {
    const [e, exp, sig] = String(state || '').split('.');
    if (!sig || +exp < Date.now()) return null;
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(env), unb64url(sig), new TextEncoder().encode(e + '.' + exp));
    return ok ? normEmail(new TextDecoder().decode(unb64url(e))) : null;
  } catch (e) { return null; }
}

/* ── Google Agenda ── */
export async function accessTokenFor(env, store, email) {
  const doc = await store.get('gcalTokens', email);
  if (!doc || !doc.refresh_token) return null;
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: env.GCAL_CLIENT_ID, client_secret: env.GCAL_CLIENT_SECRET, refresh_token: doc.refresh_token, grant_type: 'refresh_token' })
  });
  const j = await r.json().catch(() => ({}));
  if (!j.access_token) { if (j.error === 'invalid_grant') await store.del('gcalTokens', email); return null; }
  return j.access_token;
}

// id do evento = 'og' + id do agendamento (só letras a-v e dígitos, como o Google exige) — assim
// o servidor nunca precisa guardar o vínculo: criar/atualizar/apagar usam sempre o mesmo id.
export const eventIdFor = id => 'og' + String(id).toLowerCase().replace(/[^0-9a-v]/g, '');

function addMinutes(dateStr, timeStr, min) {
  const [y, m, d] = dateStr.split('-').map(Number), [hh, mm] = timeStr.split(':').map(Number);
  const t = new Date(Date.UTC(y, m - 1, d, hh, mm + min));
  const p = n => String(n).padStart(2, '0');
  return `${t.getUTCFullYear()}-${p(t.getUTCMonth() + 1)}-${p(t.getUTCDate())}T${p(t.getUTCHours())}:${p(t.getUTCMinutes())}:00`;
}

export async function upsertEvent(token, a) {
  const id = eventIdFor(a.id);
  const body = {
    summary: String(a.title || 'Consulta').slice(0, 200),
    location: a.location ? String(a.location).slice(0, 300) : undefined,
    description: a.description ? String(a.description).slice(0, 1000) : undefined,
    start: { dateTime: `${a.date}T${a.time}:00`, timeZone: TZ },
    end: { dateTime: addMinutes(a.date, a.time, Math.max(5, Math.min(480, +a.durMin || 30))), timeZone: TZ },
    status: 'confirmed'
  };
  const base = 'https://www.googleapis.com/calendar/v3/calendars/primary/events';
  const h = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  let r = await fetch(`${base}/${id}`, { method: 'PATCH', headers: h, body: JSON.stringify(body) });
  if (r.status === 404) r = await fetch(base, { method: 'POST', headers: h, body: JSON.stringify({ ...body, id }) });
  return r.ok;
}
export async function deleteEvent(token, apptId) {
  const r = await fetch(`https://www.googleapis.com/calendar/v3/calendars/primary/events/${eventIdFor(apptId)}`, { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } });
  return r.ok || r.status === 404 || r.status === 410;
}
