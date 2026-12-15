import { createRequire } from 'node:module';
import type { Env, Job } from '../src/types';
import type { ChatMsg, LLMProvider } from '../src/llm';
import type { Deps } from '../src/pipeline';

/** Minimal D1 emulation on top of node:sqlite so the real SQL and migration are exercised. */
const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite');
export function makeD1(): D1Database {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON;');
  const stmt = (sql: string, args: unknown[] = []) => ({
    bind: (...a: unknown[]) => stmt(sql, a),
    first: async () => (db.prepare(sql).get(...(args as any)) as any) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...(args as any)) as any[] }),
    run: async () => { const r = db.prepare(sql).run(...(args as any)); return { meta: { changes: Number(r.changes) } }; },
  });
  const d: any = { prepare: (sql: string) => stmt(sql), batch: async (list: any[]) => { const out = []; for (const x of list) out.push(await x.run()); return out; } };
  return d as D1Database;
}
export function fakeEmbed(dim = 64) {
  return async (texts: string[]) => texts.map((t) => {
    const v = new Array(dim).fill(0);
    for (const w of t.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []) { let h = 0; for (const c of w) h = (h * 31 + c.charCodeAt(0)) >>> 0; v[h % dim] += 1; }
    return v;
  });
}
export function makeVec() {
  const store = new Map<string, { id: string; values: number[]; namespace?: string }>();
  const cos = (a: number[], b: number[]) => { let d = 0, x = 0, y = 0; a.forEach((v, i) => { d += v * b[i]; x += v * v; y += b[i] * b[i]; }); return x && y ? d / Math.sqrt(x * y) : 0; };
  return {
    upsert: async (vs: any[]) => { vs.forEach((v) => store.set(`${v.namespace}:${v.id}`, v)); return {} as any; },
    query: async (vec: number[], o: any) => ({ matches: [...store.values()].filter((v) => v.namespace === o.namespace)
      .map((v) => ({ id: v.id, score: cos(vec, v.values) })).sort((a, b) => b.score - a.score).slice(0, o.topK) }),
  } as unknown as VectorizeIndex;
}
export class MockLLM implements LLMProvider {
  calls: ChatMsg[][] = [];
  constructor(private answer = 'پاسخ آزمایشی [1]') {}
  async chat(m: ChatMsg[]) {
    this.calls.push(m);
    const sys = m[0].content;
    if (sys.startsWith('Analyze')) return JSON.stringify({ language: 'fa', topic: 'گربه', keywords: ['گربه'], needsFresh: false, queries: ['cat'], followsUp: false });
    if (sys.startsWith('Suggest')) return JSON.stringify({ q: ['a', 'b', 'c'] });
    if (sys.startsWith('Extract')) return JSON.stringify({ rels: [{ subject: 'cat', relation: 'part_of', object: 'felidae' }, { subject: 'x', relation: 'bogus', object: 'y' }] });
    return 'summary';
  }
  async *stream(m: ChatMsg[]) { this.calls.push(m); for (const w of this.answer.split(' ')) yield w + ' '; }
}
import { ensureSchema } from '../src/schema';
export async function makeEnv(over: Partial<Env> = {}) {
  const jobs: Job[] = [];
  const DB = makeD1(); await ensureSchema(DB);
  const env = { DB, VEC: makeVec(), AI: {} as Ai,
    JOBS: { send: async (j: Job) => { jobs.push(j); } } as unknown as Queue<Job>,
    GROQ_API_KEY: 'k', EITAA_BOT_TOKEN: 'bot:token', SESSION_SECRET: 'secret', ALLOW_GUEST: 'true', ...over } as Env;
  return { env, jobs };
}
export const docs = (n = 2) => Array.from({ length: n }, (_, i) => ({
  url: i === 0 ? 'https://en.wikipedia.org/wiki/Cat' : 'https://pubmed.ncbi.nlm.nih.gov/123/', title: `Cat ${i}`, provider: i === 0 ? 'wikipedia' : 'pubmed',
  text: 'The domestic cat is a small carnivorous mammal kept as a pet worldwide. Cats sleep around fifteen hours every day on average.',
}));
export function mockDeps(llm = new MockLLM(), providerDocs = docs(2)): Deps {
  return { llm, embed: fakeEmbed(), providers: [{ name: 'mock', quick: true, search: async () => providerDocs }] };
}
export async function readSSE(res: Response) {
  const text = await res.text(); const ev: Array<{ event: string; data: any }> = [];
  for (const blk of text.split('\n\n')) { const m = blk.match(/event: (.+)\ndata: (.+)/); if (m) ev.push({ event: m[1], data: JSON.parse(m[2]) }); }
  return ev;
}
