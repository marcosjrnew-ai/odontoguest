// Sincronização do OdontoGuest com o Google Agenda de cada profissional (servidor).
// POST { idToken, action, ... } — idToken = ID token do Firebase de quem está logado.
// Ações: start (devolve a URL de autorização do Google), status, upsert, delete,
// bulk (vários agendamentos de uma vez), disconnect.
import { json, normEmail, verifyIdToken, firestoreStore, makeState, accessTokenFor, upsertEvent, deleteEvent, GCAL_SCOPE } from '../lib/gcal-lib.js';

export async function onRequestPost({ request, env }) {
  try {
    if (!env.GCAL_CLIENT_ID || !env.GCAL_CLIENT_SECRET || !env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) return json({ error: 'Backend sem credenciais configuradas.' }, 500);
    const b = await request.json().catch(() => null);
    if (!b) return json({ error: 'Pedido inválido.' }, 400);
    const me = await verifyIdToken(b.idToken);
    if (!me) return json({ error: 'Sessão inválida.' }, 401);
    const store = firestoreStore(env);

    // só profissional cadastrado numa clínica pode usar
    const myIdx = await store.get('professionalIndex', me);
    if (!myIdx || !myIdx.clinicId) return json({ error: 'Sem acesso.' }, 403);

    if (b.action === 'start') {
      const p = new URLSearchParams({
        client_id: env.GCAL_CLIENT_ID, redirect_uri: `${new URL(request.url).origin}/api/gcal-callback`, response_type: 'code',
        scope: GCAL_SCOPE, access_type: 'offline', prompt: 'consent', login_hint: me, state: await makeState(env, me)
      });
      return json({ url: 'https://accounts.google.com/o/oauth2/v2/auth?' + p });
    }
    if (b.action === 'status') {
      const d = await store.get('gcalTokens', me);
      return json({ connected: !!(d && d.refresh_token) });
    }
    if (b.action === 'disconnect') {
      const d = await store.get('gcalTokens', me);
      if (d && d.refresh_token) fetch('https://oauth2.googleapis.com/revoke?token=' + encodeURIComponent(d.refresh_token), { method: 'POST' }).catch(() => {});
      await store.del('gcalTokens', me);
      return json({ ok: true });
    }

    // upsert / delete / bulk: gravam na agenda do profissional-alvo, da mesma clínica
    const target = normEmail(b.target);
    if (!target) return json({ error: 'Profissional ausente.' }, 400);
    const tIdx = await store.get('professionalIndex', target);
    if (!tIdx || tIdx.clinicId !== myIdx.clinicId) return json({ error: 'Profissional de outra clínica.' }, 403);
    const token = await accessTokenFor(env, store, target);
    if (!token) return json({ skipped: true, reason: 'agenda-nao-conectada' });

    if (b.action === 'upsert') return json({ ok: await upsertEvent(token, b.appt || {}) });
    if (b.action === 'delete') return json({ ok: await deleteEvent(token, b.id) });
    if (b.action === 'bulk') {
      const list = Array.isArray(b.appts) ? b.appts.slice(0, 150) : [];
      let ok = 0;
      for (const a of list) if (await upsertEvent(token, a)) ok++;
      return json({ ok: true, enviados: ok, total: list.length });
    }
    return json({ error: 'Ação desconhecida.' }, 400);
  } catch (e) {
    return json({ error: 'Erro interno.', detail: String(e && e.message || e) }, 500);
  }
}
