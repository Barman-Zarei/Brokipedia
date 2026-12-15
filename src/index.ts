import type { Env, Job, Mode } from './types';
import { authenticate, signSession, verifyEitaaInitData, verifyGoogleIdToken } from './auth';
import { SECURITY_HEADERS, cleanInput, json, rateLimit, readJson } from './security';
import { GroqProvider, LLMError, currentModel, keyLooksValid } from './llm';
import { cfEmbedder } from './knowledge';
import { buildProviders } from './research/web';
import { type Deps, answerQuestion } from './pipeline';
import { handleJob, scheduledRefresh } from './jobs';
import * as mem from './memory';
import { ensureSchema } from './schema';
import { INDEX_HTML, CSP } from './ui.generated';
import { FONT_B64 } from './font.generated';
let fontBytes: Uint8Array | null = null;

let depsFactory = (env: Env): Deps => ({
  llm: new GroqProvider(env.GROQ_API_KEY, env.GROQ_MODEL, undefined, env.GROQ_BASE_URL || undefined),
  embed: cfEmbedder(env), providers: buildProviders(env),
});
export const setDepsFactory = (f: (env: Env) => Deps) => { depsFactory = f; };

/** SESSION_SECRET is recommended, but if it is missing a random one is created once and kept in D1, so setup needs fewer variables. */
async function withSecret(env: Env): Promise<Env> {
  if (env.SESSION_SECRET) return env;
  let row = await env.DB.prepare("SELECT value FROM app_secrets WHERE name='session'").first<{ value: string }>();
  if (!row) {
    const v = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
    await env.DB.prepare("INSERT OR IGNORE INTO app_secrets(name, value, created_at) VALUES ('session', ?1, ?2)").bind(v, Math.floor(Date.now() / 1000)).run();
    row = await env.DB.prepare("SELECT value FROM app_secrets WHERE name='session'").first<{ value: string }>();
  }
  return { ...env, SESSION_SECRET: row!.value };
}
async function handle(req: Request, env0: Env, ctx: ExecutionContext): Promise<Response> {
  let env = env0;
  const url = new URL(req.url); const p = url.pathname; const m = req.method;
  if (!p.startsWith('/api/')) {
    if (m !== 'GET' && m !== 'HEAD') return json({ error: 'not_found' }, 404);
    if (p === '/fonts/vazirmatn.woff2') {
      fontBytes ??= Uint8Array.from(atob(FONT_B64), (c) => c.charCodeAt(0));
      return new Response(fontBytes as unknown as BodyInit, { headers: { 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' } });
    }
    if (p !== '/' && p !== '/index.html') return json({ error: 'not_found' }, 404);
    return new Response(INDEX_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-cache' } });
  }
  if (p === '/api/health' && !url.searchParams.get('check')) return json({ ok: true });
  if (p === '/api/config' && m === 'GET') return json({ google: env0.GOOGLE_CLIENT_ID ?? '', guest: env0.ALLOW_GUEST !== 'false', eitaa: !!env0.EITAA_BOT_TOKEN });
  await ensureSchema(env.DB);
  env = await withSecret(env0);

  // Owner diagnostics: /api/health?check=llm  (rate-limited; returns only status, never the key)
  if (p === '/api/health' && url.searchParams.get('check') === 'llm') {
    if (!(await rateLimit(env.DB, `diag:${req.headers.get('CF-Connecting-IP') ?? 'unknown'}`, 5, 600))) return json({ error: 'rate_limited' }, 429);
    const base = { keySet: !!env0.GROQ_API_KEY, keyLooksValid: keyLooksValid(env0.GROQ_API_KEY) };
    try { await new GroqProvider(env0.GROQ_API_KEY ?? '', env0.GROQ_MODEL, undefined, env0.GROQ_BASE_URL || undefined).chat([{ role: 'user', content: 'ping' }], { maxTokens: 5 }); return json({ ...base, llm: 'ok', model: currentModel() }); }
    catch (e) { return json({ ...base, llm: e instanceof LLMError ? e.kind : 'error', status: e instanceof LLMError ? e.status : 0, detail: e instanceof LLMError ? e.message.slice(0, 160) : 'unknown' }, 200); }
  }

  if (p.startsWith('/api/auth/') && m === 'POST' && !(await rateLimit(env.DB, `auth:${req.headers.get('CF-Connecting-IP') ?? 'unknown'}`, 30, 600))) return json({ error: 'rate_limited' }, 429);
  if (p === '/api/auth/google' && m === 'POST') {
    if (!env.GOOGLE_CLIENT_ID) return json({ error: 'google_disabled' }, 404);
    const b = await readJson(req, 5000); const u = await verifyGoogleIdToken(cleanInput(b?.credential, 4096), env.GOOGLE_CLIENT_ID);
    if (!u) return json({ error: 'invalid_google_token' }, 401);
    const uid = `google:${u.sub}`; await mem.ensureUser(env, uid, u.name);
    return json({ token: await signSession(uid, env.SESSION_SECRET!), name: u.name });
  }
  if (p === '/api/auth/eitaa' && m === 'POST') {
    if (!env.EITAA_BOT_TOKEN) return json({ error: 'eitaa_disabled' }, 404);
    const b = await readJson(req, 4600); const initData = cleanInput(b?.initData, 4096);
    const user = await verifyEitaaInitData(initData, env.EITAA_BOT_TOKEN);
    if (!user) return json({ error: 'invalid_launch_data' }, 401);
    const uid = `eitaa:${user.id}`;
    await mem.ensureUser(env, uid, [user.first_name, user.last_name].filter(Boolean).join(' ') || user.username);
    return json({ token: await signSession(uid, env.SESSION_SECRET!), name: user.first_name ?? '' });
  }
  if (p === '/api/auth/guest' && m === 'POST') {
    if (env.ALLOW_GUEST === 'false') return json({ error: 'guest_disabled' }, 403);
    const uid = `guest:${crypto.randomUUID()}`; await mem.ensureUser(env, uid);
    return json({ token: await signSession(uid, env.SESSION_SECRET!, 7 * 86400), name: '' });
  }

  const uid = await authenticate(req, env);
  if (!uid) return json({ error: 'unauthorized' }, 401);

  if (p === '/api/ask' && m === 'POST') {
    if (!(await rateLimit(env.DB, `ask:${uid}`, 20, 600))) return json({ error: 'rate_limited' }, 429);
    const b = await readJson(req);
    const question = cleanInput(b?.question, 800);
    if (question.length < 2) return json({ error: 'invalid_question' }, 400);
    const mode: Mode = b?.mode === 'deep' ? 'deep' : 'quick';
    const conversationId = typeof b?.conversationId === 'string' && /^[0-9a-f-]{36}$/.test(b.conversationId) ? b.conversationId : undefined;
    const { readable, writable } = new TransformStream(); const w = writable.getWriter(); const enc = new TextEncoder();
    const emit = (event: string, data: unknown) => { w.write(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)).catch(() => {}); };
    ctx.waitUntil((async () => {
      try { await answerQuestion(env, depsFactory(env), { userId: uid, question, mode, conversationId }, emit); }
      catch (e) { emit('error', { message: 'internal_error', code: e instanceof LLMError ? e.kind : 'internal_error', ...(e instanceof LLMError && e.kind === 'llm_network' ? { detail: e.message.slice(0, 160) } : {}) }); console.error(e instanceof LLMError ? `${e.kind}: ${e.message}` : e); }
      finally { await w.close().catch(() => {}); }
    })());
    return new Response(readable, { headers: { 'Content-Type': 'text/event-stream; charset=utf-8', ...SECURITY_HEADERS } });
  }
  if (p === '/api/conversations' && m === 'GET') return json((await mem.listConversations(env, uid)).results);
  const cm = p.match(/^\/api\/conversations\/([0-9a-f-]{36})$/);
  if (cm && m === 'GET') { const c = await mem.getConversation(env, uid, cm[1]); return c ? json(c) : json({ error: 'not_found' }, 404); }
  if (cm && m === 'DELETE') return (await mem.deleteConversation(env, uid, cm[1])) ? json({ ok: true }) : json({ error: 'not_found' }, 404);
  if (p === '/api/settings') {
    if (m === 'GET') return json((await env.DB.prepare('SELECT theme, default_mode FROM user_settings WHERE user_id=?1').bind(uid).first()) ?? { theme: 'auto', default_mode: 'quick' });
    if (m === 'PUT') {
      const b = await readJson(req, 512);
      const theme = ['auto', 'light', 'dark'].includes(b?.theme) ? b.theme : 'auto'; const dm = b?.default_mode === 'deep' ? 'deep' : 'quick';
      await env.DB.prepare('INSERT INTO user_settings(user_id, theme, default_mode, updated_at) VALUES (?1,?2,?3,?4) ON CONFLICT(user_id) DO UPDATE SET theme=?2, default_mode=?3, updated_at=?4').bind(uid, theme, dm, Math.floor(Date.now() / 1000)).run();
      return json({ theme, default_mode: dm });
    }
  }
  return json({ error: 'not_found' }, 404);
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext) {
    try { return await handle(req, env, ctx); } catch (e) { console.error(e); return json({ error: 'internal_error' }, 500); }
  },
  async queue(batch: MessageBatch<Job>, env: Env) {
    await ensureSchema(env.DB);
    const d = depsFactory(env);
    for (const msg of batch.messages) {
      try { await handleJob(env, msg.body as any, d.embed, d.llm); msg.ack(); } catch (e) { console.error(e); msg.retry(); }
    }
  },
  async scheduled(_e: ScheduledController, env: Env, ctx: ExecutionContext) { ctx.waitUntil(ensureSchema(env.DB).then(() => scheduledRefresh(env))); },
};
