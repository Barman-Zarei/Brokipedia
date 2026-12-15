import type { Env } from './types';
import type { ChatMsg, LLMProvider } from './llm';

const now = () => Math.floor(Date.now() / 1000);
export async function ensureUser(env: Env, userId: string, name?: string) {
  await env.DB.prepare('INSERT OR IGNORE INTO users(id, display_name, created_at) VALUES (?1,?2,?3)').bind(userId, name ?? null, now()).run();
}
/** Every query is scoped by user_id: a user can never read or delete another user's conversation. */
export async function getOrCreateConversation(env: Env, userId: string, id: string | undefined, title: string) {
  if (id) {
    const c = await env.DB.prepare('SELECT id, summary, summarized_upto FROM conversations WHERE id=?1 AND user_id=?2').bind(id, userId).first<any>();
    if (c) return c as { id: string; summary: string; summarized_upto: number };
    return null; // unknown or foreign id
  }
  const nid = crypto.randomUUID(); const t = now();
  await env.DB.prepare('INSERT INTO conversations(id, user_id, title, created_at, updated_at) VALUES (?1,?2,?3,?4,?5)').bind(nid, userId, title.slice(0, 80), t, t).run();
  return { id: nid, summary: '', summarized_upto: 0 };
}
export async function addMessage(env: Env, userId: string, convId: string, role: 'user' | 'assistant', content: string, sources?: unknown) {
  await env.DB.prepare('INSERT INTO messages(conversation_id, user_id, role, content, sources_json, created_at) VALUES (?1,?2,?3,?4,?5,?6)')
    .bind(convId, userId, role, content, sources ? JSON.stringify(sources) : null, now()).run();
  await env.DB.prepare('UPDATE conversations SET updated_at=?1 WHERE id=?2 AND user_id=?3').bind(now(), convId, userId).run();
}
export async function recentMessages(env: Env, userId: string, convId: string, limit = 6): Promise<ChatMsg[]> {
  const r = await env.DB.prepare('SELECT role, content FROM messages WHERE conversation_id=?1 AND user_id=?2 ORDER BY id DESC LIMIT ?3').bind(convId, userId, limit).all<any>();
  return r.results.reverse().map((m) => ({ role: m.role, content: String(m.content).slice(0, 1500) }));
}
export const listConversations = (env: Env, userId: string) =>
  env.DB.prepare('SELECT id, title, updated_at FROM conversations WHERE user_id=?1 ORDER BY updated_at DESC LIMIT 50').bind(userId).all();
export async function getConversation(env: Env, userId: string, id: string) {
  const c = await env.DB.prepare('SELECT id, title FROM conversations WHERE id=?1 AND user_id=?2').bind(id, userId).first();
  if (!c) return null;
  const m = await env.DB.prepare('SELECT role, content, sources_json, created_at FROM messages WHERE conversation_id=?1 AND user_id=?2 ORDER BY id').bind(id, userId).all();
  return { ...c, messages: m.results };
}
export async function deleteConversation(env: Env, userId: string, id: string) {
  const r = await env.DB.prepare('DELETE FROM conversations WHERE id=?1 AND user_id=?2').bind(id, userId).run();
  return (r.meta?.changes ?? 0) > 0;
}
/** Keeps prompts small: once >12 unsummarised messages exist, fold the older ones into the summary. */
export async function maybeSummarize(env: Env, llm: LLMProvider, userId: string, conv: { id: string; summary: string; summarized_upto: number }) {
  const rows = await env.DB.prepare('SELECT id, role, content FROM messages WHERE conversation_id=?1 AND user_id=?2 AND id>?3 ORDER BY id').bind(conv.id, userId, conv.summarized_upto).all<any>();
  if (rows.results.length <= 12) return;
  const old = rows.results.slice(0, rows.results.length - 6);
  const text = old.map((m) => `${m.role}: ${String(m.content).slice(0, 500)}`).join('\n');
  const summary = await llm.chat([
    { role: 'system', content: 'Summarize the conversation in under 120 words, in its original language. Keep names, topics and open questions.' },
    { role: 'user', content: `Previous summary: ${conv.summary}\n\n${text}` },
  ], { maxTokens: 300 });
  await env.DB.prepare('UPDATE conversations SET summary=?1, summarized_upto=?2 WHERE id=?3 AND user_id=?4').bind(summary.slice(0, 1500), old[old.length - 1].id, conv.id, userId).run();
}
