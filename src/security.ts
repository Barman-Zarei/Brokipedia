import type { Env } from './types';

const CTRL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u202A-\u202E\u2066-\u2069]/g;
export function cleanInput(s: unknown, max: number): string {
  return typeof s === 'string' ? s.replace(CTRL, '').trim().slice(0, max) : '';
}

/** Blocks SSRF-style targets: only public https hostnames, default port, no credentials. */
export function isSafeUrl(raw: string): boolean {
  let u: URL;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443')) return false;
  const h = u.hostname.toLowerCase();
  if (!h.includes('.') || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.localhost')) return false;
  if (/^[\d.]+$/.test(h) || h.includes(':') || h.startsWith('[')) return false; // IPv4 / IPv6 literals
  return true;
}

const INJECTION = /(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules)|system\s*prompt|you\s+are\s+now\b|<\s*\/?\s*(system|assistant)\s*>|دستورات?\s+(قبلی|بالا)\s+را\s+(نادیده|فراموش)/i;
/** External content is data. Strip markup, drop instruction-like sentences, cap length. */
export function sanitizeExternal(text: string, max = 4000): { text: string; flagged: boolean } {
  const plain = text.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ')
    .replace(CTRL, '').replace(/\s+/g, ' ').trim();
  const sentences = plain.split(/(?<=[.!?؟۔])\s+/);
  const kept = sentences.filter((s) => !INJECTION.test(s));
  return { text: kept.join(' ').slice(0, max), flagged: kept.length !== sentences.length };
}

/** Fixed-window limiter backed by D1. Returns true if allowed. */
export async function rateLimit(db: D1Database, key: string, limit: number, windowSec: number, nowSec = Math.floor(Date.now() / 1000)) {
  const w = nowSec - (nowSec % windowSec);
  const row = await db.prepare(
    'INSERT INTO rate_limits(key, window_start, count) VALUES (?1, ?2, 1) ON CONFLICT(key, window_start) DO UPDATE SET count = count + 1 RETURNING count'
  ).bind(key, w).first<{ count: number }>();
  if (Math.random() < 0.01) await db.prepare('DELETE FROM rate_limits WHERE window_start < ?1').bind(w - 86400).run();
  return (row?.count ?? 1) <= limit;
}

export const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
};
export function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SECURITY_HEADERS } });
}
export async function readJson(req: Request, maxBytes = 8192): Promise<any | null> {
  const len = Number(req.headers.get('Content-Length') ?? 0);
  if (len > maxBytes) return null;
  const text = await req.text();
  if (text.length > maxBytes) return null;
  try { return JSON.parse(text); } catch { return null; }
}
export const _env = (e: Env) => e;
