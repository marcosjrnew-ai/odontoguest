// Retorno do Google depois que o profissional autoriza o acesso à agenda dele.
// Troca o código por um refresh_token e guarda no Firestore (coleção gcalTokens,
// negada ao navegador). Depois volta pro app com ?gcal=ok ou ?gcal=erro&motivo=...
// (o motivo é só um código curto, sem nenhum segredo).
import { firestoreStore, readState } from '../lib/gcal-lib.js';

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const volta = (r, motivo) => Response.redirect(`${url.origin}/?gcal=${r}` + (motivo ? '&motivo=' + encodeURIComponent(String(motivo).slice(0, 120)) : ''), 302);
  try {
    if (url.searchParams.get('error')) return volta('erro', 'google:' + url.searchParams.get('error'));
    const email = await readState(env, url.searchParams.get('state'));
    const code = url.searchParams.get('code');
    if (!email) return volta('erro', 'state-invalido-ou-expirado');
    if (!code) return volta('erro', 'sem-codigo');
    if (!env.GCAL_CLIENT_ID || !env.GCAL_CLIENT_SECRET) return volta('erro', 'segredos-ausentes');
    const r = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code, client_id: env.GCAL_CLIENT_ID, client_secret: env.GCAL_CLIENT_SECRET, redirect_uri: `${url.origin}/api/gcal-callback`, grant_type: 'authorization_code' })
    });
    const j = await r.json().catch(() => ({}));
    if (!j.refresh_token) return volta('erro', 'troca:' + (j.error || r.status) + (j.error_description ? ' ' + j.error_description : (j.access_token ? ' sem-refresh-token' : '')));
    try {
      await firestoreStore(env).setStrings('gcalTokens', email, { refresh_token: j.refresh_token, connectedAt: new Date().toISOString() });
    } catch (e) { return volta('erro', 'firestore:' + (e && e.message || e)); }
    return volta('ok');
  } catch (e) { return volta('erro', 'excecao:' + (e && e.message || e)); }
}
