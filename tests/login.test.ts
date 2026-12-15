import { afterEach, describe, expect, it, vi } from 'vitest';
import { JSDOM } from 'jsdom';
import worker from '../src/index';
import { verifyGoogleIdToken } from '../src/auth';
import { INDEX_HTML } from '../src/ui.generated';
import { makeEnv } from './helpers';

const CID = '123-abc.apps.googleusercontent.com';
const NOW = Math.floor(Date.now() / 1000);
const good = { iss: 'https://accounts.google.com', aud: CID, sub: 'g-42', exp: String(NOW + 3600), email_verified: 'true', given_name: 'Sara', email: 'sara@example.com' };
const stubGoogle = (payload: any, status = 200) => vi.stubGlobal('fetch', async (u: string) => {
  expect(u).toContain('https://oauth2.googleapis.com/tokeninfo?id_token='); return new Response(JSON.stringify(payload), { status }); });
afterEach(() => vi.unstubAllGlobals());
const call = (env: any, path: string, init: RequestInit = {}) => worker.fetch(new Request('https://x.test' + path, { ...init, headers: { 'Content-Type': 'application/json', ...(init.headers ?? {}) } }), env, { waitUntil() {} } as any);
const post = (env: any, path: string, body: unknown) => call(env, path, { method: 'POST', body: JSON.stringify(body) });

describe('Google sign-in (server)', () => {
  it('verifyGoogleIdToken accepts a valid token and rejects every bad variant', async () => {
    stubGoogle(good); expect(await verifyGoogleIdToken('tok', CID)).toEqual({ sub: 'g-42', name: 'Sara' });
    for (const bad of [{ ...good, aud: 'other-client' }, { ...good, iss: 'evil.com' }, { ...good, exp: String(NOW - 5) }, { ...good, email_verified: 'false' }, { ...good, sub: '' }]) {
      stubGoogle(bad); expect(await verifyGoogleIdToken('tok', CID), JSON.stringify(bad)).toBeNull();
    }
    stubGoogle({ error: 'invalid_token' }, 400); expect(await verifyGoogleIdToken('tok', CID)).toBeNull();
    vi.stubGlobal('fetch', async () => { throw new Error('network'); }); expect(await verifyGoogleIdToken('tok', CID)).toBeNull();
    expect(await verifyGoogleIdToken('', CID)).toBeNull(); expect(await verifyGoogleIdToken('x'.repeat(5000), CID)).toBeNull(); expect(await verifyGoogleIdToken('tok', '')).toBeNull();
  });
  it('POST /api/auth/google issues a session bound to the Google account; same account => same user', async () => {
    const { env } = await makeEnv({ GOOGLE_CLIENT_ID: CID }); stubGoogle(good);
    const r = await post(env, '/api/auth/google', { credential: 'tok' }); expect(r.status).toBe(200);
    const { token, name } = (await r.json()) as any; expect(name).toBe('Sara');
    expect((await call(env, '/api/conversations', { headers: { Authorization: `Bearer ${token}` } })).status).toBe(200);
    expect((await env.DB.prepare("SELECT id, display_name FROM users WHERE id='google:g-42'").first<any>()).display_name).toBe('Sara');
    expect(JSON.stringify(await env.DB.prepare('SELECT * FROM users').all())).not.toContain('sara@example.com'); // email is never stored
  });
  it('rejects forged/foreign tokens and is disabled without GOOGLE_CLIENT_ID', async () => {
    const { env } = await makeEnv({ GOOGLE_CLIENT_ID: CID }); stubGoogle({ ...good, aud: 'someone-elses-app' });
    expect((await post(env, '/api/auth/google', { credential: 'tok' })).status).toBe(401);
    expect((await post(env, '/api/auth/google', {})).status).toBe(401);
    const off = await makeEnv(); expect((await post(off.env, '/api/auth/google', { credential: 'tok' })).status).toBe(404);
  });
  it('Eitaa login is optional: disabled (404) when no bot token is configured', async () => {
    const { env } = await makeEnv({ EITAA_BOT_TOKEN: undefined }); expect((await post(env, '/api/auth/eitaa', { initData: 'x' })).status).toBe(404);
  });
  it('/api/config exposes only public flags (never secrets)', async () => {
    const { env } = await makeEnv({ GOOGLE_CLIENT_ID: CID }); const c = (await (await call(env, '/api/config')).json()) as any;
    expect(c).toEqual({ google: CID, guest: true, eitaa: true }); expect(JSON.stringify(c)).not.toContain('secret');
    const g = await makeEnv({ ALLOW_GUEST: 'false', EITAA_BOT_TOKEN: undefined }); expect(await (await call(g.env, '/api/config')).json()).toEqual({ google: '', guest: false, eitaa: false });
  });
  it('rate limits authentication attempts per IP', async () => {
    const { env } = await makeEnv({ GOOGLE_CLIENT_ID: CID }); stubGoogle({ error: 'x' }, 400); let last = 0;
    for (let i = 0; i < 32; i++) last = (await call(env, '/api/auth/google', { method: 'POST', body: JSON.stringify({ credential: 't' }), headers: { 'CF-Connecting-IP': '1.2.3.4' } })).status;
    expect(last).toBe(429);
  });
});

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
function openApp(cfg: any, opts: { stubGoogle?: boolean; saved?: string; settingsOk?: boolean } = {}) {
  const calls: string[] = []; let gCfg: any = null; let rendered = false;
  const dom = new JSDOM(INDEX_HTML, { runScripts: 'dangerously', url: 'https://app.test/', pretendToBeVisual: true, beforeParse(w: any) {
    w.TextDecoder = TextDecoder; w.matchMedia = () => ({ matches: false, addEventListener() {} });
    if (opts.saved) w.localStorage.setItem('bk_t', opts.saved);
    if (opts.stubGoogle) w.google = { accounts: { id: { initialize: (c: any) => { gCfg = c; }, renderButton: () => { rendered = true; } } } };
    w.fetch = async (u: string, init: any) => { calls.push(`${init?.method ?? 'GET'} ${u}`); const ok = (o: any) => ({ ok: true, status: 200, json: async () => o });
      if (u === '/api/config') return ok(cfg);
      if (u === '/api/auth/guest') return ok({ token: 'guest-tok', name: '' });
      if (u === '/api/auth/google') return init.body.includes('good') ? ok({ token: 'google-tok', name: 'Sara' }) : { ok: false, status: 401, json: async () => ({}) };
      if (u === '/api/settings') return opts.settingsOk === false ? { ok: false, status: 401, json: async () => ({}) } : ok({ theme: 'auto', default_mode: 'quick' });
      return { ok: false, status: 404, json: async () => ({}) }; };
  } });
  return { dom, doc: dom.window.document as Document, w: dom.window as any, calls, g: () => gCfg, rendered: () => rendered };
}

describe('login screen (jsdom)', () => {
  it('Google configured: shows "Continue with Google" + guest button; Google callback signs the user in', async () => {
    const a = openApp({ google: CID, guest: true, eitaa: false }, { stubGoogle: true }); await tick();
    expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(true); expect(a.rendered()).toBe(true);
    expect(a.g().client_id).toBe(CID); expect((a.doc.querySelector('#bGuest') as HTMLElement).hidden).toBe(false);
    expect(a.calls).not.toContain('POST /api/auth/guest'); // no silent guest login when Google is offered
    await a.g().callback({ credential: 'good-credential' }); await tick();
    expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(false); expect(a.w.localStorage.getItem('bk_t')).toBe('google-tok');
    expect(a.doc.querySelector('#who')!.textContent).toBe('Sara');
  });
  it('failed Google sign-in shows an error and keeps the login open', async () => {
    const a = openApp({ google: CID, guest: true, eitaa: false }, { stubGoogle: true }); await tick();
    await a.g().callback({ credential: 'forged' }); await tick();
    expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(true); expect(a.doc.querySelector('#lgErr')!.textContent!.length).toBeGreaterThan(3);
  });
  it('guest button works; guest hidden when ALLOW_GUEST=false', async () => {
    const a = openApp({ google: CID, guest: true, eitaa: false }, { stubGoogle: true }); await tick();
    (a.doc.querySelector('#bGuest') as HTMLElement).click(); await tick();
    expect(a.w.localStorage.getItem('bk_t')).toBe('guest-tok'); expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(false);
    const b = openApp({ google: CID, guest: false, eitaa: false }, { stubGoogle: true }); await tick(); expect((b.doc.querySelector('#bGuest') as HTMLElement).hidden).toBe(true);
  });
  it('no Google configured: automatic guest login (no login screen)', async () => {
    const a = openApp({ google: '', guest: true, eitaa: false }); await tick();
    expect(a.calls).toContain('POST /api/auth/guest'); expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(false);
  });
  it('saved session is reused; an expired one falls back to the login screen', async () => {
    const a = openApp({ google: CID, guest: true, eitaa: false }, { stubGoogle: true, saved: 'old-tok' }); await tick();
    expect(a.doc.querySelector('#login')!.classList.contains('open')).toBe(false); expect(a.calls).not.toContain('POST /api/auth/guest');
    const b = openApp({ google: CID, guest: true, eitaa: false }, { stubGoogle: true, saved: 'old-tok', settingsOk: false }); await tick();
    expect(b.doc.querySelector('#login')!.classList.contains('open')).toBe(true); expect(b.w.localStorage.getItem('bk_t')).toBeNull();
  });
  it('sign-out clears the stored session', async () => {
    const a = openApp({ google: '', guest: true, eitaa: false }); await tick(); expect(a.w.localStorage.getItem('bk_t')).toBe('guest-tok');
    (a.doc.querySelector('#bOut') as HTMLElement).click(); expect(a.w.localStorage.getItem('bk_t')).toBeNull();
  });
});
