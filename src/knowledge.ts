import type { Doc, Env, SourceRef } from './types';
import { sha256Hex } from './crypto';
import { credibility, domainOf, extractClaims, isVerified, tokens, verify } from './verify';

export const EMBED_MODEL = '@cf/baai/bge-m3';
export type Embedder = (texts: string[]) => Promise<number[][]>;
export const cfEmbedder = (env: Env): Embedder => async (texts) => {
  if (!env.AI) throw new Error('no AI binding');
  const r: any = await env.AI.run(EMBED_MODEL as any, { text: texts } as any);
  return r.data as number[][];
};
const DAY = 86400;
export const ttlFor = (timeSensitive: boolean) => (timeSensitive ? 6 * 3600 : 30 * DAY);
const now = () => Math.floor(Date.now() / 1000);
const norm = (s: string) => tokens(s).join(' ');

export interface Retrieved { text: string; url: string; title: string; provider: string; verified: boolean; score: number; retrievedAt: number }

export async function ingest(env: Env, embed: Embedder, a: { topic: string; docs: Doc[]; confidence: number; independentDomains: number; timeSensitive: boolean; keywords?: string[] }) {
  const t = now(); let stored = 0;
  const v = verify(a.docs, a.keywords ?? tokens(a.topic));
  const status = a.independentDomains >= 2 && a.confidence >= 0.8 && v.conflicts.length === 0 ? 'verified' : 'unverified';
  for (const d of a.docs) {
    const dom = domainOf(d.url); if (!dom) continue;
    await env.DB.prepare('INSERT INTO sources(url, domain, provider, title, credibility, last_checked_at) VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(url) DO UPDATE SET title=?4, available=1, last_checked_at=?6')
      .bind(d.url, dom, d.provider, d.title ?? '', credibility(d.url), t).run();
    const src = await env.DB.prepare('SELECT id FROM sources WHERE url=?1').bind(d.url).first<{ id: number }>();
    const hash = await sha256Hex(d.text);
    const dupe = await env.DB.prepare('SELECT id FROM source_snapshots WHERE source_id=?1 AND content_hash=?2').bind(src!.id, hash).first();
    if (dupe) continue; // unchanged content: do not re-ingest
    let snapText = d.text.slice(0, 20000);
    if (env.R2) { await env.R2.put(`snapshots/${hash}.txt`, d.text); snapText = d.text.slice(0, 2000); } // full text in R2, excerpt in D1
    const snap = await env.DB.prepare('INSERT INTO source_snapshots(source_id, content_hash, text, published_at, retrieved_at) VALUES (?1,?2,?3,?4,?5) RETURNING id')
      .bind(src!.id, hash, snapText, d.publishedAt ?? null, t).first<{ id: number }>();
    const prev = await env.DB.prepare("SELECT id, version FROM knowledge_items WHERE source_id=?1 AND status!='superseded' ORDER BY id DESC LIMIT 1").bind(src!.id).first<{ id: number; version: number }>();
    if (prev) await env.DB.prepare("UPDATE knowledge_items SET status='superseded' WHERE source_id=?1 AND status!='superseded'").bind(src!.id).run();
    const item = await env.DB.prepare('INSERT INTO knowledge_items(topic, snapshot_id, source_id, status, confidence, time_sensitive, version, supersedes_id, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) RETURNING id')
      .bind(a.topic.slice(0, 200), snap!.id, src!.id, status, a.confidence, a.timeSensitive ? 1 : 0, (prev?.version ?? 0) + 1, prev?.id ?? null, t, t + ttlFor(a.timeSensitive)).first<{ id: number }>();
    const claims = extractClaims([d], a.keywords ?? tokens(a.topic), 4);
    for (const c of claims) {
      const ch = await sha256Hex(norm(c.text));
      const ins = await env.DB.prepare('INSERT OR IGNORE INTO knowledge_claims(item_id, text, content_hash, embedding_model) VALUES (?1,?2,?3,?4) RETURNING id')
        .bind(item!.id, c.text, ch, EMBED_MODEL).first<{ id: number }>();
      if (!ins) continue; // duplicate claim already known
      stored++;
      try {
        const [vec] = await embed([c.text]);
        await env.VEC!.upsert([{ id: `c${ins.id}`, values: vec, namespace: 'claims' }]);
        await env.DB.prepare('UPDATE knowledge_claims SET vector_id=?1 WHERE id=?2').bind(`c${ins.id}`, ins.id).run();
      } catch { /* embedding unavailable: claim stays searchable through FTS */ }
    }
  }
  await env.DB.prepare('INSERT INTO verification_records(confidence, independent_domains, conflicts_json, created_at) VALUES (?1,?2,?3,?4)')
    .bind(a.confidence, a.independentDomains, JSON.stringify(v.conflicts.map((c) => [c.a.url, c.b.url])), t).run();
  return { stored, status };
}

export async function searchInternal(env: Env, embed: Embedder, question: string, keywords: string[], limit = 6): Promise<Retrieved[]> {
  const ids = new Map<number, number>(); // claim id -> score
  try {
    const [vec] = await embed([question]);
    const r = await env.VEC!.query(vec, { topK: limit + 4, namespace: 'claims' });
    for (const m of r.matches) if (m.score >= MIN_VECTOR_SCORE) ids.set(Number(m.id.slice(1)), m.score);
  } catch { /* fall back to FTS only */ }
  const q = [...new Set(keywords.flatMap(tokens))].slice(0, 8).map((k) => `"${k.replace(/"/g, '')}"`).join(' OR ');
  if (q) {
    const f = await env.DB.prepare('SELECT rowid AS id FROM claims_fts WHERE claims_fts MATCH ?1 ORDER BY rank LIMIT ?2').bind(q, limit).all<{ id: number }>();
    for (const r of f.results) ids.set(r.id, Math.max(ids.get(r.id) ?? 0, 0.55));
  }
  if (!ids.size) return [];
  const list = [...ids.keys()]; const ph = list.map((_, i) => `?${i + 1}`).join(',');
  const rows = await env.DB.prepare(
    `SELECT c.id, c.text, i.status, i.expires_at, s.url, s.title, s.provider, st.retrieved_at
     FROM knowledge_claims c JOIN knowledge_items i ON i.id=c.item_id JOIN sources s ON s.id=i.source_id JOIN source_snapshots st ON st.id=i.snapshot_id
     WHERE c.id IN (${ph}) AND i.status!='superseded'`).bind(...list).all<any>();
  const t = now();
  return rows.results.filter((r) => !(r.expires_at && r.expires_at < t))
    .map((r) => ({ text: r.text, url: r.url, title: r.title, provider: r.provider, verified: r.status === 'verified', score: ids.get(r.id) ?? 0, retrievedAt: r.retrieved_at }))
    .sort((a, b) => b.score - a.score).slice(0, limit);
}

// ---- Smart cache ----
export function cosine(a: number[], b: number[]) {
  let d = 0, x = 0, y = 0; for (let i = 0; i < a.length; i++) { d += a[i] * b[i]; x += a[i] * a[i]; y += b[i] * b[i]; }
  return x && y ? d / Math.sqrt(x * y) : 0;
}
export const CACHE_THRESHOLD = 0.93;
export const MIN_VECTOR_SCORE = 0.5; // below this a vector hit is treated as unrelated
export interface CacheHit { answer: string; sources: SourceRef[]; confidence: number }
export async function cacheLookup(env: Env, embed: Embedder, q: string, lang: string, mode: string): Promise<CacheHit | null> {
  try {
    const [vec] = await embed([q]);
    const r = await env.VEC!.query(vec, { topK: 3, namespace: 'cache' });
    for (const m of r.matches) {
      if (m.score < CACHE_THRESHOLD) continue;
      const row = await env.DB.prepare('SELECT * FROM cache_entries WHERE id=?1 AND invalidated=0 AND expires_at>?2 AND lang=?3 AND (mode=?4 OR mode=\'deep\')')
        .bind(Number(m.id.slice(1)), now(), lang, mode).first<any>();
      if (row) return { answer: row.answer, sources: JSON.parse(row.sources_json), confidence: row.confidence };
    }
  } catch { /* cache is best-effort */ }
  return null;
}
export async function cacheStore(env: Env, embed: Embedder, e: { q: string; lang: string; mode: string; answer: string; sources: SourceRef[]; confidence: number; timeSensitive: boolean }) {
  const t = now();
  const row = await env.DB.prepare('INSERT INTO cache_entries(question, lang, mode, answer, sources_json, confidence, time_sensitive, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) RETURNING id')
    .bind(e.q, e.lang, e.mode, e.answer, JSON.stringify(e.sources), e.confidence, e.timeSensitive ? 1 : 0, t, t + ttlFor(e.timeSensitive)).first<{ id: number }>();
  try { const [vec] = await embed([e.q]); await env.VEC!.upsert([{ id: `q${row!.id}`, values: vec, namespace: 'cache' }]); } catch { /* ignore */ }
}

// ---- Knowledge graph ----
export const RELATIONS = ['related_to', 'part_of', 'created_by', 'located_in', 'published_by', 'contradicts', 'supports'] as const;
export async function addRelations(env: Env, rels: Array<{ subject: string; relation: string; object: string }>, itemId?: number) {
  for (const r of rels.slice(0, 20)) {
    if (!RELATIONS.includes(r.relation as any) || !r.subject || !r.object) continue;
    await env.DB.prepare('INSERT OR IGNORE INTO knowledge_relationships(subject, relation, object, item_id, created_at) VALUES (?1,?2,?3,?4,?5)')
      .bind(r.subject.slice(0, 120).toLowerCase(), r.relation, r.object.slice(0, 120).toLowerCase(), itemId ?? null, now()).run();
  }
}
/** One-hop expansion: entities related to the given keywords, used to widen retrieval. */
export async function expandKeywords(env: Env, keywords: string[]): Promise<string[]> {
  const ks = keywords.map((k) => k.toLowerCase()).slice(0, 5); if (!ks.length) return [];
  const ph = ks.map((_, i) => `?${i + 1}`).join(',');
  const r = await env.DB.prepare(`SELECT subject, object FROM knowledge_relationships WHERE subject IN (${ph}) OR object IN (${ph}) LIMIT 10`).bind(...ks).all<{ subject: string; object: string }>();
  return [...new Set(r.results.flatMap((x) => [x.subject, x.object]).filter((x) => !ks.includes(x)))].slice(0, 5);
}
