import { describe, expect, it, vi } from 'vitest';
import worker, { setDepsFactory } from '../src/index';
import { signSession } from '../src/auth';
import { cacheLookup, cacheStore, cosine, ingest, searchInternal, expandKeywords, addRelations } from '../src/knowledge';
import * as mem from '../src/memory';
import { handleJob, scheduledRefresh } from '../src/jobs';
import { MockLLM, docs, fakeEmbed, makeEnv, mockDeps, readSSE } from './helpers';

const ctx = () => { const p: Promise<unknown>[] = []; return { c: { waitUntil: (x: Promise<unknown>) => { p.push(x); }, passThroughOnException() {} } as unknown as ExecutionContext, done: () => Promise.all(p) }; };
const call = async (env: any, path: string, init: RequestInit = {}, token?: string) => {
  const { c, done } = ctx();
  const res = await worker.fetch(new Request('https://x.test' + path, { ...init, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(init.headers ?? {}) } }), env, c);
  return { res, done };
};
const tok = (uid: string, env: any) => signSession(uid, env.SESSION_SECRET);

describe('API endpoints', () => {
  it('requires auth, validates input, limits body size', async () => {
    const { env } = await makeEnv(); setDepsFactory(() => mockDeps());
    expect((await call(env, '/api/ask', { method: 'POST', body: '{}' })).res.status).toBe(401);
    const t = await tok('guest:a', env); await mem.ensureUser(env, 'guest:a');
    expect((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'x' }) }, t)).res.status).toBe(400);
    expect((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'a'.repeat(9000) }) }, t)).res.status).toBe(400);
    expect((await call(env, '/api/eitaa-nope')).res.status).toBe(401);
    expect((await call(env, '/api/auth/eitaa', { method: 'POST', body: JSON.stringify({ initData: 'bad' }) })).res.status).toBe(401);
    expect((await call(env, '/api/health')).res.status).toBe(200);
    expect(await (await call(env, '/')).res.text()).toContain('Brokipedia');
  });
  it('guest auth is on by default and can be disabled with ALLOW_GUEST=false', async () => {
    const { env } = await makeEnv({ ALLOW_GUEST: 'false' }); expect((await call(env, '/api/auth/guest', { method: 'POST' })).res.status).toBe(403);
    const on = await makeEnv({ ALLOW_GUEST: undefined }); expect((await call(on.env, '/api/auth/guest', { method: 'POST' })).res.status).toBe(200);
  });
  it('works without SESSION_SECRET: one is generated once, persisted, and isolated per database', async () => {
    const a = await makeEnv({ SESSION_SECRET: undefined as any }); const b = await makeEnv({ SESSION_SECRET: undefined as any });
    const t1 = ((await (await call(a.env, '/api/auth/guest', { method: 'POST' })).res.json()) as any).token;
    expect((await call(a.env, '/api/conversations', {}, t1)).res.status).toBe(200);          // token verifies on a later request
    expect((await call(b.env, '/api/conversations', {}, t1)).res.status).toBe(401);          // other deployment rejects it
    expect((await a.env.DB.prepare('SELECT COUNT(*) n FROM app_secrets').first<any>()).n).toBe(1);
  });
  it('rate limits /api/ask', async () => {
    const { env } = await makeEnv(); setDepsFactory(() => mockDeps()); await mem.ensureUser(env, 'guest:r'); const t = await tok('guest:r', env);
    let last = 0; for (let i = 0; i < 21; i++) { const { res, done } = await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'hello cat' }) }, t); last = res.status; if (res.status === 200) { await res.text(); await done(); } }
    expect(last).toBe(429);
  });
  it('end-to-end ask: streams stages, sources, answer; stores memory; queues ingestion; second ask hits cache', async () => {
    const { env, jobs } = await makeEnv(); const llm = new MockLLM(); setDepsFactory(() => mockDeps(llm));
    const { res: g } = await call(env, '/api/auth/guest', { method: 'POST' }); const { token } = await g.json() as any;
    const { res, done } = await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'گربه چیست؟', mode: 'quick' }) }, token);
    const ev = await readSSE(res); await done();
    const names = ev.map((e) => e.event);
    expect(names).toEqual(expect.arrayContaining(['meta', 'stage', 'sources', 'token', 'followups', 'done']));
    expect(ev.find((e) => e.event === 'sources')!.data).toHaveLength(2);
    expect(ev.filter((e) => e.event === 'token').map((e) => e.data.text).join('')).toContain('پاسخ آزمایشی');
    expect(jobs).toHaveLength(1);
    const cid = ev.find((e) => e.event === 'meta')!.data.conversationId;
    const conv = await (await call(env, `/api/conversations/${cid}`, {}, token)).res.json() as any;
    expect(conv.messages.map((m: any) => m.role)).toEqual(['user', 'assistant']);
    // source text reaches the model only inside <source> tags with the injection rule in the system prompt
    const answerCall = llm.calls.find((c) => c[0].content.includes('untrusted'))!; expect(answerCall[answerCall.length - 1].content).toContain('<source id="1"');
    const second = await readSSE((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'گربه چیست؟', mode: 'quick' }) }, token)).res);
    expect(second.find((e) => e.event === 'done')!.data.cached).toBe(true);
  });
  it('reports a failing search backend explicitly and never invents sources', async () => {
    const { env } = await makeEnv(); const d = mockDeps(); d.providers = [{ name: 'down', quick: true, search: async () => { throw new Error('tavily:401'); } }]; setDepsFactory(() => d);
    await mem.ensureUser(env, 'guest:z'); const ev = await readSSE((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'what is x' }) }, await tok('guest:z', env))).res);
    expect(ev.find((e) => e.event === 'warning')!.data.unavailable).toEqual(['down']);
    expect(ev.find((e) => e.event === 'error')!.data).toMatchObject({ code: 'search_failed', detail: 'tavily:401' });
    expect(ev.some((e) => e.event === 'token')).toBe(false);
  });
});

describe('LLM failure reporting', () => {
  it('an LLM auth/model failure reaches the client as a specific error code (no secrets)', async () => {
    const { env } = await makeEnv(); const { LLMError } = await import('../src/llm'); const d = mockDeps();
    d.llm = { chat: async () => { throw new Error('skip'); }, stream: async function* () { throw new LLMError(401, 'llm_auth', 'Groq error 401: Invalid API Key'); } } as any; setDepsFactory(() => d);
    await mem.ensureUser(env, 'guest:e'); const ev = await readSSE((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'hello cat' }) }, await tok('guest:e', env))).res);
    const e = ev.find((x) => x.event === 'error')!; expect(e.data).toEqual({ message: 'internal_error', code: 'llm_auth' }); expect(JSON.stringify(e)).not.toMatch(/Invalid API Key|Bearer/);
  });
});

describe('owner diagnostics /api/health?check=llm', () => {
  it('reports key shape and Groq status without ever returning the key; is rate limited', async () => {
    const KEY = 'gsk_SUPERSECRET_abcdefghijklmnopqrstuvwxyz'; const { env } = await makeEnv({ GROQ_API_KEY: KEY });
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ error: { code: 'invalid_api_key', message: 'Invalid API Key' } }), { status: 401 }));
    const r = (await call(env, '/api/health?check=llm')).res; const j: any = await r.json(); const raw = JSON.stringify(j);
    expect(j).toMatchObject({ keySet: true, keyLooksValid: true, llm: 'llm_auth', status: 401 }); expect(raw).not.toContain('SUPERSECRET');
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ choices: [{ message: { content: 'pong' } }] })));
    expect(((await (await call(env, '/api/health?check=llm')).res.json()) as any).llm).toBe('ok');
    const bad = await makeEnv({ GROQ_API_KEY: 'gsk_کلید فارسی' }); const b: any = await (await call(bad.env, '/api/health?check=llm')).res.json();
    expect(b).toMatchObject({ keySet: true, keyLooksValid: false, llm: 'llm_auth' });
    let last = 0; for (let i = 0; i < 6; i++) last = (await call(env, '/api/health?check=llm')).res.status; expect(last).toBe(429);
    vi.unstubAllGlobals();
  });
});

describe('optional bindings (only DB + GROQ key are required)', () => {
  it('works with no AI, Vectorize or Queue: answers, learns inline, retrieves by keyword', async () => {
    const { env } = await makeEnv(); delete (env as any).VEC; delete (env as any).AI; delete (env as any).JOBS;
    const d = mockDeps(); d.embed = async () => { throw new Error('no AI binding'); }; setDepsFactory(() => d);
    const { res: g } = await call(env, '/api/auth/guest', { method: 'POST' }); const { token } = (await g.json()) as any;
    const ev = await readSSE((await call(env, '/api/ask', { method: 'POST', body: JSON.stringify({ question: 'گربه چیست؟' }) }, token)).res);
    expect(ev.map((e) => e.event)).toContain('done'); expect(ev.some((e) => e.event === 'error')).toBe(false);
    expect((await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_claims').first<any>()).n).toBeGreaterThan(0); // learned inline
    const r = await searchInternal(env, d.embed, 'domestic cat pet', ['cat']); expect(r.length).toBeGreaterThan(0); // keyword (FTS) retrieval still works
    expect(await scheduledRefresh(env)).toBe(0); // cron is a safe no-op without a queue
  });
});

describe('conversation memory isolation', () => {
  it("one user cannot read, continue or delete another user's conversation", async () => {
    const { env } = await makeEnv(); await mem.ensureUser(env, 'u1'); await mem.ensureUser(env, 'u2');
    const c = (await mem.getOrCreateConversation(env, 'u1', undefined, 'secret topic'))!;
    await mem.addMessage(env, 'u1', c.id, 'user', 'private');
    expect(await mem.getConversation(env, 'u2', c.id)).toBeNull();
    expect(await mem.getOrCreateConversation(env, 'u2', c.id, 't')).toBeNull();
    expect(await mem.deleteConversation(env, 'u2', c.id)).toBe(false);
    expect((await mem.listConversations(env, 'u2')).results).toHaveLength(0);
    expect(await mem.deleteConversation(env, 'u1', c.id)).toBe(true);
    expect(await mem.getConversation(env, 'u1', c.id)).toBeNull();
    expect((await env.DB.prepare('SELECT COUNT(*) AS n FROM messages').first<{ n: number }>())!.n).toBe(0); // cascade
  });
  it('summarizes long conversations', async () => {
    const { env } = await makeEnv(); await mem.ensureUser(env, 'u'); const c = (await mem.getOrCreateConversation(env, 'u', undefined, 't'))!;
    for (let i = 0; i < 14; i++) await mem.addMessage(env, 'u', c.id, i % 2 ? 'assistant' : 'user', `m${i}`);
    await mem.maybeSummarize(env, new MockLLM(), 'u', c);
    const row = await env.DB.prepare('SELECT summary, summarized_upto FROM conversations WHERE id=?1').bind(c.id).first<any>();
    expect(row.summary).toBe('summary'); expect(row.summarized_upto).toBeGreaterThan(0);
  });
});

describe('knowledge base, cache and graph', () => {
  const embed = fakeEmbed();
  it('ingests verified vs unverified separately, dedupes, versions and supersedes', async () => {
    const { env } = await makeEnv();
    await ingest(env, embed, { topic: 'cat', docs: docs(2), confidence: 0.95, independentDomains: 2, timeSensitive: false, keywords: ['cat'] });
    expect((await env.DB.prepare("SELECT COUNT(*) n FROM knowledge_items WHERE status='verified'").first<any>()).n).toBe(2);
    const before = (await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_claims').first<any>()).n;
    await ingest(env, embed, { topic: 'cat', docs: docs(2), confidence: 0.95, independentDomains: 2, timeSensitive: false, keywords: ['cat'] });
    expect((await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_claims').first<any>()).n).toBe(before); // identical content skipped
    const changed = docs(1); changed[0].text = 'The domestic cat has been kept by humans for roughly ten thousand years in many cultures.';
    await ingest(env, embed, { topic: 'cat', docs: changed, confidence: 0.4, independentDomains: 1, timeSensitive: false, keywords: ['cat'] });
    const items = await env.DB.prepare('SELECT status, version, supersedes_id FROM knowledge_items WHERE source_id=(SELECT id FROM sources WHERE url=?1) ORDER BY id').bind(changed[0].url).all<any>();
    expect(items.results.map((r) => [r.status, r.version])).toEqual([['superseded', 1], ['unverified', 2]]);
    expect(items.results[1].supersedes_id).not.toBeNull();
  });
  it('retrieves internal knowledge via vector + full-text search', async () => {
    const { env } = await makeEnv(); await ingest(env, embed, { topic: 'cat', docs: docs(2), confidence: 0.95, independentDomains: 2, timeSensitive: false, keywords: ['cat', 'mammal'] });
    const r = await searchInternal(env, embed, 'domestic cat mammal pet', ['cat']);
    expect(r.length).toBeGreaterThan(0); expect(r[0].verified).toBe(true); expect(r[0].url).toMatch(/^https:/);
    expect(await searchInternal(env, embed, 'quantum chromodynamics', ['quark'])).toEqual([]);
  });
  it('expired knowledge is not returned', async () => {
    const { env } = await makeEnv(); await ingest(env, embed, { topic: 'cat', docs: docs(1), confidence: 0.5, independentDomains: 1, timeSensitive: true, keywords: ['cat'] });
    await env.DB.prepare('UPDATE knowledge_items SET expires_at=1').run();
    expect(await searchInternal(env, embed, 'domestic cat', ['cat'])).toEqual([]);
  });
  it('smart cache: semantic match, language, expiry, invalidation', async () => {
    const { env } = await makeEnv(); const e = { q: 'how long do cats sleep each day', lang: 'en', mode: 'quick', answer: 'about 15h', sources: [], confidence: 0.9, timeSensitive: false };
    await cacheStore(env, embed, e);
    expect((await cacheLookup(env, embed, 'how long do cats sleep each day', 'en', 'quick'))?.answer).toBe('about 15h');
    expect(await cacheLookup(env, embed, 'how long do cats sleep each day', 'fa', 'quick')).toBeNull();
    expect(await cacheLookup(env, embed, 'rocket engine thrust', 'en', 'quick')).toBeNull();
    await env.DB.prepare('UPDATE cache_entries SET expires_at=1').run(); expect(await cacheLookup(env, embed, e.q, 'en', 'quick')).toBeNull();
    expect(cosine([1, 0], [1, 0])).toBe(1); expect(cosine([1, 0], [0, 1])).toBe(0);
  });
  it('knowledge graph stores only allowed relations and expands keywords', async () => {
    const { env } = await makeEnv(); await addRelations(env, [{ subject: 'Cat', relation: 'part_of', object: 'Felidae' }, { subject: 'a', relation: 'hacks', object: 'b' }]);
    expect((await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_relationships').first<any>()).n).toBe(1);
    expect(await expandKeywords(env, ['cat'])).toEqual(['felidae']);
  });
});

describe('background jobs', () => {
  it('ingest job stores knowledge and graph relations; cron queues expired items', async () => {
    const { env, jobs } = await makeEnv(); const llm = new MockLLM();
    await handleJob(env, { type: 'ingest', topic: 'cat', docs: docs(2), confidence: 0.95, independentDomains: 2, timeSensitive: true, ingestKeywords: ['cat'] } as any, fakeEmbed(), llm);
    expect((await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_claims').first<any>()).n).toBeGreaterThan(0);
    expect((await env.DB.prepare('SELECT COUNT(*) n FROM knowledge_relationships').first<any>()).n).toBe(1);
    expect(await scheduledRefresh(env)).toBe(0);
    await env.DB.prepare('UPDATE knowledge_items SET expires_at=1').run();
    expect(await scheduledRefresh(env)).toBe(2); expect(jobs.every((j) => j.type === 'revalidate')).toBe(true);
  });
});
