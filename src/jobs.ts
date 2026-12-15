import type { Env, Job } from './types';
import { type Embedder, addRelations, ingest } from './knowledge';
import { sha256Hex } from './crypto';
import { isSafeUrl, sanitizeExternal } from './security';
import { type LLMProvider, parseJsonLoose } from './llm';

const now = () => Math.floor(Date.now() / 1000);

export async function handleJob(env: Env, job: Job & { ingestKeywords?: string[] }, embed: Embedder, llm: LLMProvider) {
  if (job.type === 'ingest') {
    await ingest(env, embed, { ...job, keywords: job.ingestKeywords });
    // knowledge graph: ask the model for relations, store only the allowed relation types
    try {
      const text = job.docs.map((d) => d.text.slice(0, 600)).join('\n').slice(0, 2400);
      const r = parseJsonLoose<{ rels: Array<{ subject: string; relation: string; object: string }> }>(await llm.chat([
        { role: 'system', content: 'Extract up to 8 entity relations from the text. JSON only: {"rels":[{"subject","relation","object"}]}; relation must be one of related_to, part_of, created_by, located_in, published_by. Use only facts stated in the text.' },
        { role: 'user', content: text },
      ], { json: true, maxTokens: 400 }));
      if (r?.rels) await addRelations(env, r.rels);
    } catch { /* graph is best-effort */ }
  } else if (job.type === 'revalidate') {
    const it = await env.DB.prepare('SELECT i.id, i.topic, i.confidence, i.time_sensitive, s.url, s.id AS sid, s.provider, s.title FROM knowledge_items i JOIN sources s ON s.id=i.source_id WHERE i.id=?1 AND i.status!=\'superseded\'').bind(job.itemId).first<any>();
    if (!it || !isSafeUrl(it.url)) return;
    try {
      const r = await fetch(it.url, { headers: { 'User-Agent': 'Brokipedia/1.0' }, signal: AbortSignal.timeout(8000) });
      if (!r.ok) { await env.DB.prepare('UPDATE sources SET available=0, last_checked_at=?1 WHERE id=?2').bind(now(), it.sid).run(); return; }
      const text = sanitizeExternal(await r.text(), 6000).text;
      const latest = await env.DB.prepare('SELECT content_hash FROM source_snapshots WHERE source_id=?1 ORDER BY id DESC LIMIT 1').bind(it.sid).first<{ content_hash: string }>();
      if (latest && latest.content_hash === (await sha256Hex(text))) {
        // unchanged: just extend freshness instead of re-processing
        await env.DB.prepare('UPDATE knowledge_items SET expires_at=?1 WHERE id=?2').bind(now() + (it.time_sensitive ? 6 * 3600 : 30 * 86400), it.id).run();
        await env.DB.prepare('UPDATE sources SET last_checked_at=?1 WHERE id=?2').bind(now(), it.sid).run(); return;
      }
      await ingest(env, embed, { topic: it.topic, docs: [{ url: it.url, title: it.title, provider: it.provider, text }], confidence: it.confidence, independentDomains: 1, timeSensitive: !!it.time_sensitive });
      await env.DB.prepare("UPDATE cache_entries SET invalidated=1 WHERE time_sensitive=1").run();
    } catch { await env.DB.prepare('UPDATE sources SET last_checked_at=?1 WHERE id=?2').bind(now(), it.sid).run(); }
  }
}

/** Cron: queue revalidation for expired items; drop stale cache. */
export async function scheduledRefresh(env: Env) {
  const t = now();
  if (!env.JOBS) { await env.DB.prepare('DELETE FROM cache_entries WHERE expires_at<?1').bind(t - 7 * 86400).run(); return 0; } // revalidation needs the Queue
  const due = await env.DB.prepare("SELECT id FROM knowledge_items WHERE status!='superseded' AND expires_at IS NOT NULL AND expires_at<?1 ORDER BY expires_at LIMIT 50").bind(t).all<{ id: number }>();
  for (const r of due.results) await env.JOBS.send({ type: 'revalidate', itemId: r.id });
  await env.DB.prepare('DELETE FROM cache_entries WHERE expires_at<?1').bind(t - 7 * 86400).run();
  return due.results.length;
}
