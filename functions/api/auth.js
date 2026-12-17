// Cloudflare Pages Function — login por usuário/e-mail + senha e por biometria (passkey/WebAuthn).
//
// Mesma ideia do google-login.js: o servidor só confirma "quem é" (e devolve um custom token do
// Firebase pra esse e-mail); "quem pode" continua no array D.professionals do cliente e nas regras
// do Firestore (exists() no documento do profissional).
//
// Credenciais ficam em coleções de RAIZ do Firestore que as regras NÃO liberam pro cliente
// (negado por padrão) — só esta Function lê/escreve, com a conta de serviço (REST + JWT, sem SDK):
//   credentials/{email}        -> {username, hash, salt, iter, mustChange, fails, lockUntil, passkeys(JSON)}
//   usernameIndex/{username}   -> {email}
// A senha nunca é guardada: só PBKDF2-SHA256 com sal próprio. 5 erros seguidos travam 15 min.
//
// Ações (POST JSON, campo "action"):
//   login          {id, password}                     -> {email, firebaseToken, mustChange}
//   set            {idToken, email, username?, password?, mustChange?, current?}
//                  (admin define/redefine de qualquer um; cada um troca a própria com a senha atual)
//   pk_begin       {}                                 -> {challenge}          (público)
//   pk_reg_finish  {idToken, challenge, id, clientDataJSON, publicKey, alg}   (registrar biometria)
//   pk_login       {challenge, id, clientDataJSON, authenticatorData, signature, userHandle}
//   pk_clear       {idToken}                          (remove as biometrias do próprio usuário)

const PROJECT_ID = 'odontoguest-app';
const PBKDF2_ITER = 30000;          // nativo no Workers; o CPU do plano grátis é curto, por isso não 100k
const MAX_FAILS = 5, LOCK_MS = 15 * 60 * 1000;

export async function onRequestPost(context) {
  try {
    const { request, env } = context;
    if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) return json({ error: 'Backend sem credenciais do Firebase configuradas.' }, 500);
    const body = await request.json().catch(() => null);
    if (!body || typeof body.action !== 'string') return json({ error: 'Pedido inválido.' }, 400);
    const origin = new URL(request.url).origin;
    const ctx = { env, origin, hostname: new URL(request.url).hostname, store: firestoreStore(env) };
    return await handle(body, ctx);
  } catch (err) {
    return json({ error: 'Erro interno na function.', detail: String(err && err.message || err) }, 500);
  }
}

export async function handle(body, ctx) {
  switch (body.action) {
    case 'login': return actLogin(body, ctx);
    case 'set': return actSet(body, ctx);
    case 'pk_begin': return json({ challenge: await makeChallenge(ctx.env) });
    case 'pk_reg_finish': return actPkRegFinish(body, ctx);
    case 'pk_login': return actPkLogin(body, ctx);
    case 'pk_clear': return actPkClear(body, ctx);
    default: return json({ error: 'Ação desconhecida.' }, 400);
  }
}

/* ───────────── login por senha ───────────── */
const normEmail = s => String(s || '').toLowerCase().trim();
const normUser = s => String(s || '').toLowerCase().trim();
const BAD = () => json({ error: 'Usuário ou senha incorretos.' }, 401);

async function emailDoId(id, store) {
  id = String(id || '').trim();
  if (!id) return null;
  if (id.includes('@')) return normEmail(id);
  const ix = await store.get('usernameIndex', normUser(id));
  return ix && ix.email ? normEmail(ix.email) : null;
}

async function actLogin(b, ctx) {
  const { store, env } = ctx;
  const email = await emailDoId(b.id, store);
  const password = String(b.password || '');
  if (!email || !password) return BAD();
  const cr = await store.get('credentials', email);
  if (!cr || !cr.hash) { await fakeHash(password); return BAD(); }
  const now = Date.now();
  if ((+cr.lockUntil || 0) > now) return json({ error: 'Muitas tentativas. Tente de novo em alguns minutos.' }, 429);
  const ok = await verifyPassword(password, cr);
  if (!ok) {
    const fails = (+cr.fails || 0) + 1;
    await store.set('credentials', email, fails >= MAX_FAILS ? { fails: 0, lockUntil: now + LOCK_MS } : { fails });
    return BAD();
  }
  if (cr.fails || cr.lockUntil) await store.set('credentials', email, { fails: 0, lockUntil: 0 });
  const firebaseToken = await mintFirebaseCustomToken(env.FIREBASE_CLIENT_EMAIL, env.FIREBASE_PRIVATE_KEY, email);
  return json({ email, nome: '', firebaseToken, mustChange: !!cr.mustChange });
}

async function hashPassword(password, saltB64, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: iter }, key, 256);
  return b64(new Uint8Array(bits));
}
async function verifyPassword(password, cr) {
  const h = await hashPassword(password, cr.salt, +cr.iter || PBKDF2_ITER);
  return timingEq(h, String(cr.hash));
}
async function fakeHash(p) { try { await hashPassword(p, b64(crypto.getRandomValues(new Uint8Array(16))), PBKDF2_ITER); } catch (e) { /* tempo parecido */ } }
function timingEq(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }

/* ───────────── definir/trocar senha e usuário ───────────── */
async function actSet(b, ctx) {
  const { store } = ctx;
  const caller = await verifyIdToken(b.idToken);
  if (!caller) return json({ error: 'Sessão inválida. Entre de novo.' }, 401);
  const target = normEmail(b.email || caller);
  const isSelf = target === caller;
  const callerInfo = await proInfo(store, caller);
  if (!callerInfo) return json({ error: 'Você não está cadastrado numa clínica.' }, 403);
  const isAdmin = ['admin', 'dev'].includes(callerInfo.profile);
  if (!isSelf && !isAdmin) return json({ error: 'Só o Administrador pode alterar o acesso de outra pessoa.' }, 403);
  if (!await store.get(`clinics/${callerInfo.clinicId}/professionals`, target)) return json({ error: 'Esse e-mail não é de um profissional desta clínica.' }, 404);

  const cur = (await store.get('credentials', target)) || {};
  const patch = {};
  if (b.username !== undefined) {
    if (!isAdmin) return json({ error: 'Só o Administrador define o nome de usuário.' }, 403);
    const u = normUser(b.username);
    if (u && !/^[a-z0-9._-]{3,30}$/.test(u)) return json({ error: 'Usuário: 3 a 30 caracteres (letras, números, ponto, traço ou sublinhado).' }, 400);
    if (u) {
      const owner = await store.get('usernameIndex', u);
      if (owner && normEmail(owner.email) !== target) return json({ error: 'Esse nome de usuário já está em uso.' }, 409);
      await store.set('usernameIndex', u, { email: target });
    }
    if (cur.username && cur.username !== u) await store.del('usernameIndex', cur.username);
    patch.username = u;
  }
  if (b.password !== undefined && b.password !== '') {
    const pw = String(b.password);
    if (pw.length < 8) return json({ error: 'A senha precisa ter pelo menos 8 caracteres.' }, 400);
    if (isSelf && cur.hash && (!b.current || !await verifyPassword(String(b.current), cur))) return json({ error: 'Senha atual incorreta.' }, 403);
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    patch.salt = salt; patch.iter = PBKDF2_ITER; patch.hash = await hashPassword(pw, salt, PBKDF2_ITER);
    patch.fails = 0; patch.lockUntil = 0;
    patch.mustChange = isSelf ? false : (b.mustChange !== false);   // senha definida pelo admin = provisória
  }
  if (!Object.keys(patch).length) return json({ error: 'Nada para alterar.' }, 400);
  await store.set('credentials', target, patch);
  return json({ ok: true });
}

async function proInfo(store, email) {
  const ix = await store.get('professionalIndex', email);
  if (!ix || !ix.clinicId) return null;
  const pro = await store.get(`clinics/${ix.clinicId}/professionals`, email);
  return pro ? { clinicId: ix.clinicId, profile: String(pro.profile || '') } : null;
}

/* ───────────── biometria (WebAuthn) ───────────── */
async function hmacKey(env) {
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('og-challenge|' + env.FIREBASE_PRIVATE_KEY));
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function makeChallenge(env) {
  const base = Date.now().toString(36) + '.' + b64url(crypto.getRandomValues(new Uint8Array(16)));
  const mac = await crypto.subtle.sign('HMAC', await hmacKey(env), new TextEncoder().encode(base));
  return base + '.' + b64url(new Uint8Array(mac));
}
async function checkChallenge(ch, env) {
  const p = String(ch || '').split('.');
  if (p.length !== 3) return false;
  const base = p[0] + '.' + p[1];
  const ok = await crypto.subtle.verify('HMAC', await hmacKey(env), unb64url(p[2]), new TextEncoder().encode(base));
  const ts = parseInt(p[0], 36);
  return ok && Date.now() - ts < 5 * 60 * 1000 && ts <= Date.now() + 60000;
}
function parseClientData(cdB64, type, challenge, ctx) {
  const raw = unb64url(cdB64);
  const cd = JSON.parse(new TextDecoder().decode(raw));
  if (cd.type !== type) throw new Error('tipo');
  if (new TextDecoder().decode(unb64url(cd.challenge)) !== challenge) throw new Error('desafio');
  if (cd.origin !== ctx.origin) throw new Error('origem');
  return raw;
}

async function actPkRegFinish(b, ctx) {
  const { store, env } = ctx;
  const caller = await verifyIdToken(b.idToken);
  if (!caller) return json({ error: 'Sessão inválida. Entre de novo.' }, 401);
  if (!await proInfo(store, caller)) return json({ error: 'Você não está cadastrado numa clínica.' }, 403);
  try {
    if (!await checkChallenge(b.challenge, env)) throw new Error('desafio expirado');
    parseClientData(b.clientDataJSON, 'webauthn.create', b.challenge, ctx);
    const alg = +b.alg; if (alg !== -7 && alg !== -257) throw new Error('algoritmo não suportado');
    await importPub(b.publicKey, alg);   // valida a chave
    const cur = (await store.get('credentials', caller)) || {};
    const list = parsePk(cur.passkeys).filter(k => k.id !== b.id);
    list.push({ id: String(b.id), pub: String(b.publicKey), alg, name: String(b.name || '').slice(0, 40), created: Date.now() });
    await store.set('credentials', caller, { passkeys: JSON.stringify(list.slice(-5)) });
    return json({ ok: true });
  } catch (e) { return json({ error: 'Não foi possível registrar a biometria (' + (e.message || e) + ').' }, 400); }
}

async function actPkLogin(b, ctx) {
  const { store, env } = ctx;
  const FAIL = () => json({ error: 'Biometria não reconhecida. Entre com senha ou Google.' }, 401);
  try {
    if (!await checkChallenge(b.challenge, env)) return json({ error: 'Pedido expirado, tente de novo.' }, 401);
    const email = normEmail(new TextDecoder().decode(unb64url(b.userHandle || '')));
    if (!email) return FAIL();
    const cr = await store.get('credentials', email);
    const key = cr && parsePk(cr.passkeys).find(k => k.id === b.id);
    if (!key) return FAIL();
    const cdRaw = parseClientData(b.clientDataJSON, 'webauthn.get', b.challenge, ctx);
    const ad = unb64url(b.authenticatorData);
    const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ctx.hostname)));
    for (let i = 0; i < 32; i++) if (ad[i] !== rpHash[i]) return FAIL();
    if (!(ad[32] & 0x01) || !(ad[32] & 0x04)) return FAIL();   // precisa de presença + verificação do usuário
    const cdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', cdRaw));
    const data = new Uint8Array(ad.length + 32); data.set(ad, 0); data.set(cdHash, ad.length);
    const pub = await importPub(key.pub, key.alg);
    const sig = unb64url(b.signature);
    const ok = key.alg === -7
      ? await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, derToRaw(sig), data)
      : await crypto.subtle.verify('RSASSA-PKCS1-v1_5', pub, sig, data);
    if (!ok) return FAIL();
    const firebaseToken = await mintFirebaseCustomToken(env.FIREBASE_CLIENT_EMAIL, env.FIREBASE_PRIVATE_KEY, email);
    return json({ email, nome: '', firebaseToken, mustChange: false });
  } catch (e) { return FAIL(); }
}

async function actPkClear(b, ctx) {
  const caller = await verifyIdToken(b.idToken);
  if (!caller) return json({ error: 'Sessão inválida. Entre de novo.' }, 401);
  await ctx.store.set('credentials', caller, { passkeys: '[]' });
  return json({ ok: true });
}

const parsePk = s => { try { const a = JSON.parse(s || '[]'); return Array.isArray(a) ? a : []; } catch (e) { return []; } };
function importPub(spkiB64url, alg) {
  const algo = alg === -7 ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  return crypto.subtle.importKey('spki', unb64url(spkiB64url), algo, false, ['verify']);
}
// assinatura ECDSA do WebAuthn vem em DER; o WebCrypto quer r||s (64 bytes)
function derToRaw(der) {
  let o = 2; if (der[1] & 0x80) o = 2 + (der[1] & 0x7f);
  const rd = (off) => { if (der[off] !== 0x02) throw new Error('der'); const len = der[off + 1]; let v = der.slice(off + 2, off + 2 + len); while (v.length > 32 && v[0] === 0) v = v.slice(1); const out = new Uint8Array(32); out.set(v, 32 - v.length); return [out, off + 2 + len]; };
  const [r, n] = rd(o); const [s] = rd(n);
  const raw = new Uint8Array(64); raw.set(r, 0); raw.set(s, 32); return raw;
}

/* ───────────── verificação do ID token do Firebase (quem está logado) ───────────── */
let _jwks = null, _jwksTs = 0;
async function verifyIdToken(tok) {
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
    return ok && pay.sub ? normEmail(pay.sub) : null;   // uid do custom token = e-mail normalizado
  } catch (e) { return null; }
}

/* ───────────── Firestore REST com a conta de serviço ───────────── */
function firestoreStore(env) {
  const base = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents/`;
  let tok = null, exp = 0;
  const token = async () => {
    if (tok && Date.now() < exp) return tok;
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: env.FIREBASE_CLIENT_EMAIL, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 };
    const jwt = await signJwt(claims, env.FIREBASE_PRIVATE_KEY);
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + jwt });
    const j = await r.json(); if (!j.access_token) throw new Error('token de serviço: ' + (j.error_description || j.error || r.status));
    tok = j.access_token; exp = Date.now() + 50 * 60 * 1000; return tok;
  };
  const url = (col, id) => base + col.split('/').map(encodeURIComponent).join('/') + '/' + encodeURIComponent(id);
  const dec = f => { const o = {}; for (const k in (f || {})) { const v = f[k]; o[k] = 'stringValue' in v ? v.stringValue : 'integerValue' in v ? +v.integerValue : 'booleanValue' in v ? v.booleanValue : null; } return o; };
  const enc = o => { const f = {}; for (const k in o) { const v = o[k]; f[k] = typeof v === 'string' ? { stringValue: v } : typeof v === 'boolean' ? { booleanValue: v } : { integerValue: String(Math.round(v || 0)) }; } return f; };
  return {
    async get(col, id) { const r = await fetch(url(col, id), { headers: { Authorization: 'Bearer ' + await token() } }); if (r.status === 404) return null; if (!r.ok) throw new Error('firestore ' + r.status); return dec((await r.json()).fields); },
    async set(col, id, obj) { const q = Object.keys(obj).map(k => 'updateMask.fieldPaths=' + encodeURIComponent(k)).join('&'); const r = await fetch(url(col, id) + '?' + q, { method: 'PATCH', headers: { Authorization: 'Bearer ' + await token(), 'Content-Type': 'application/json' }, body: JSON.stringify({ fields: enc(obj) }) }); if (!r.ok) throw new Error('firestore ' + r.status); },
    async del(col, id) { await fetch(url(col, id), { method: 'DELETE', headers: { Authorization: 'Bearer ' + await token() } }); }
  };
}

/* ───────────── JWT / base64 ───────────── */
async function signJwt(claims, pem) {
  const semAssinar = b64urlStr(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + b64urlStr(JSON.stringify(claims));
  const chave = await crypto.subtle.importKey('pkcs8', pemParaArrayBuffer(pem), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  return semAssinar + '.' + b64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', chave, new TextEncoder().encode(semAssinar))));
}
export async function mintFirebaseCustomToken(clientEmail, privateKeyPem, email) {
  const agora = Math.floor(Date.now() / 1000);
  return signJwt({ iss: clientEmail, sub: clientEmail, aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit', iat: agora, exp: agora + 3600, uid: email, claims: { email } }, privateKeyPem);
}
function json(obj, status) { return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json' } }); }
function b64(bytes) { let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
function unb64(s) { const bin = atob(s); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
function b64url(bytes) { return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function b64urlStr(str) { return b64url(new TextEncoder().encode(str)); }
function unb64url(s) { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return unb64(s); }
function pemParaArrayBuffer(pem) {
  const b = pem.replace(/-----BEGIN PRIVATE KEY-----/, '').replace(/-----END PRIVATE KEY-----/, '').replace(/\\n/g, '').replace(/\s+/g, '');
  return unb64(b).buffer;
}
