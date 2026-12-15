import type { Doc, Env } from '../types';
import { isSafeUrl, sanitizeExternal } from '../security';
import { CURATED_PROVIDERS, type SourceProvider } from './providers';

export interface SearchHit { title: string; url: string; snippet: string; date?: number; engine: string }
export interface SearchEngine { name: string; search(q: string, deep: boolean, signal: AbortSignal): Promise<SearchHit[]> }

const enc = encodeURIComponent;
const BROWSER_UA = 'Mozilla/5.0 (compatible; BrokipediaBot/1.0)';
const decodeEntities = (s: string) => s.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
  .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Math.min(Number(n), 0x10ffff)));
const strip = (s: string) => decodeEntities(s.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const secs = (d?: string | number) => { const t = typeof d === 'number' ? d : d ? Date.parse(d) : NaN; return Number.isFinite(t) ? Math.floor(t / 1000) : undefined; };

/** Errors carry only engine name + HTTP status (never keys), so they are safe to show to the owner. */
async function http(engine: string, url: string, init: RequestInit, signal: AbortSignal): Promise<Response> {
  let r: Response;
  try { r = await fetch(url, { ...init, signal }); } catch { throw new Error(`${engine}:network`); }
  if (!r.ok) throw new Error(`${engine}:${r.status}`);
  return r;
}

export const tavily = (key: string): SearchEngine => ({
  name: 'tavily',
  async search(q, deep, signal) {
    const r = await http('tavily', 'https://api.tavily.com/search', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      body: JSON.stringify({ query: q, search_depth: deep ? 'advanced' : 'basic', max_results: deep ? 8 : 5, include_answer: false }) }, signal);
    const j: any = await r.json();
    return (j.results ?? []).map((x: any) => ({ title: x.title ?? '', url: x.url, snippet: strip(x.content ?? ''), date: secs(x.published_date), engine: 'tavily' }));
  },
});
export const brave = (key: string): SearchEngine => ({
  name: 'brave',
  async search(q, deep, signal) {
    const r = await http('brave', `https://api.search.brave.com/res/v1/web/search?q=${enc(q)}&count=${deep ? 10 : 6}`, { headers: { Accept: 'application/json', 'X-Subscription-Token': key } }, signal);
    const j: any = await r.json();
    return (j.web?.results ?? []).map((x: any) => ({ title: strip(x.title ?? ''), url: x.url, snippet: strip(x.description ?? ''), date: secs(x.page_age), engine: 'brave' }));
  },
});
export const googleCse = (key: string, cx: string): SearchEngine => ({
  name: 'google',
  async search(q, deep, signal) {
    const r = await http('google', `https://www.googleapis.com/customsearch/v1?key=${enc(key)}&cx=${enc(cx)}&q=${enc(q)}&num=${deep ? 10 : 6}`, {}, signal);
    const j: any = await r.json();
    return (j.items ?? []).map((x: any) => ({ title: strip(x.title ?? ''), url: x.link, snippet: strip(x.snippet ?? ''), engine: 'google' }));
  },
});
export const searxng = (base: string): SearchEngine => ({
  name: 'searxng',
  async search(q, deep, signal) {
    if (!isSafeUrl(base)) throw new Error('searxng:unsafe_url');
    const r = await http('searxng', `${base.replace(/\/$/, '')}/search?q=${enc(q)}&format=json&safesearch=0`, { headers: { 'User-Agent': BROWSER_UA } }, signal);
    const j: any = await r.json();
    return (j.results ?? []).slice(0, deep ? 10 : 6).map((x: any) => ({ title: strip(x.title ?? ''), url: x.url, snippet: strip(x.content ?? ''), date: secs(x.publishedDate), engine: 'searxng' }));
  },
});
/** Keyless best-effort fallback. DuckDuckGo may block datacenter IPs; a keyed engine is far more reliable. */
export function parseDuckDuckGo(html: string): SearchHit[] {
  const links = [...html.matchAll(/<a\b([^>]*class="[^"]*result__a[^"]*"[^>]*)>([\s\S]*?)<\/a>/g)];
  const snips = [...html.matchAll(/<a\b[^>]*class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/a>/g)];
  return links.map((m, i) => {
    let href = decodeEntities(m[1].match(/href="([^"]+)"/)?.[1] ?? '');
    if (href.startsWith('//')) href = 'https:' + href;
    try { const u = new URL(href); if (u.searchParams.get('uddg')) href = u.searchParams.get('uddg')!; } catch { /* keep */ }
    return { title: strip(m[2]), url: href, snippet: strip(snips[i]?.[1] ?? ''), engine: 'duckduckgo' };
  }).filter((h) => h.url.startsWith('https://'));
}
export const duckduckgo = (): SearchEngine => ({
  name: 'duckduckgo',
  async search(q, _deep, signal) {
    const r = await http('duckduckgo', `https://html.duckduckgo.com/html/?q=${enc(q)}`, { headers: { 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0', Accept: 'text/html' } }, signal);
    const html = await r.text(); const hits = parseDuckDuckGo(html);
    if (!hits.length && /anomaly|captcha|challenge/i.test(html)) throw new Error('duckduckgo:blocked');
    return hits;
  },
});

export function makeEngines(env: Partial<Env>): SearchEngine[] {
  const e: SearchEngine[] = [];
  if (env.TAVILY_API_KEY) e.push(tavily(env.TAVILY_API_KEY));
  if (env.BRAVE_API_KEY) e.push(brave(env.BRAVE_API_KEY));
  if (env.GOOGLE_CSE_KEY && env.GOOGLE_CSE_CX) e.push(googleCse(env.GOOGLE_CSE_KEY, env.GOOGLE_CSE_CX));
  if (env.SEARXNG_URL) e.push(searxng(env.SEARXNG_URL));
  return e.length ? e : [duckduckgo()];
}

// ---------- page fetching + readable text extraction ----------
export function extractReadable(html: string): { title: string; text: string; date?: number } {
  const title = strip(html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? '');
  const date = secs(html.match(/<meta[^>]+(?:property|name|itemprop)=["'](?:article:published_time|datePublished|date|pubdate)["'][^>]*content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/"datePublished"\s*:\s*"([^"]+)"/)?.[1]);
  const body = html.replace(/<(script|style|noscript|svg|nav|header|footer|aside|form|iframe|template)\b[\s\S]*?<\/\1>/gi, ' ').replace(/<!--[\s\S]*?-->/g, ' ');
  const parts = [...body.matchAll(/<(p|li|h1|h2|h3|blockquote)\b[^>]*>([\s\S]*?)<\/\1>/gi)].map((m) => strip(m[2])).filter((t) => t.length >= 40);
  return { title, text: sanitizeExternal(parts.join(' '), 5000).text, date };
}
async function readLimited(r: Response, max: number): Promise<string> {
  if (!r.body) return (await r.text()).slice(0, max);
  const reader = r.body.getReader(); const dec = new TextDecoder(); let out = ''; let bytes = 0;
  for (;;) { const { value, done } = await reader.read(); if (done) break; bytes += value.length; out += dec.decode(value, { stream: true }); if (bytes >= max) { await reader.cancel().catch(() => {}); break; } }
  return out;
}
export type PageFetcher = (url: string, signal: AbortSignal) => Promise<{ title: string; text: string; date?: number } | null>;
export const fetchPage: PageFetcher = async (url, signal) => {
  if (!isSafeUrl(url)) return null;
  const r = await fetch(url, { signal, headers: { 'User-Agent': BROWSER_UA, Accept: 'text/html,application/xhtml+xml' }, redirect: 'follow' });
  if (!r.ok || !isSafeUrl(r.url || url)) return null;
  if (!/html|text\/plain/i.test(r.headers.get('content-type') ?? '')) return null;
  return extractReadable(await readLimited(r, 300_000));
};

// ---------- merging + provider ----------
const canon = (u: string) => { try { const x = new URL(u); x.hash = ''; [...x.searchParams.keys()].filter((k) => /^(utm_|fbclid|gclid|ref$)/i.test(k)).forEach((k) => x.searchParams.delete(k)); return (x.hostname.replace(/^www\./, '') + x.pathname.replace(/\/$/, '') + x.search).toLowerCase(); } catch { return u; } };
/** Round-robin across engines, de-duplicate by URL, at most 2 results per site (so one domain cannot dominate the comparison). */
export function mergeHits(lists: SearchHit[][], limit: number): SearchHit[] {
  const out: SearchHit[] = []; const seen = new Set<string>(); const perHost = new Map<string, number>();
  for (let i = 0; out.length < limit; i++) {
    let any = false;
    for (const l of lists) {
      const h = l[i]; if (!h) continue; any = true;
      if (out.length >= limit || !isSafeUrl(h.url)) continue;
      const k = canon(h.url); const host = new URL(h.url).hostname.replace(/^www\./, '');
      if (seen.has(k) || (perHost.get(host) ?? 0) >= 2) continue;
      seen.add(k); perHost.set(host, (perHost.get(host) ?? 0) + 1); out.push(h);
    }
    if (!any) break;
  }
  return out;
}
export function makeWebProvider(engines: SearchEngine[], pages: PageFetcher = fetchPage): SourceProvider {
  return {
    name: 'web', kind: 'api', quick: true,
    async search(q, _lang, signal, opts) {
      const deep = !!opts?.deep;
      const settled = await Promise.allSettled(engines.map((e) => e.search(q, deep, signal)));
      const lists: SearchHit[][] = []; const errs: string[] = [];
      settled.forEach((s, i) => (s.status === 'fulfilled' ? lists.push(s.value) : errs.push(String(s.reason?.message ?? `${engines[i].name}:error`))));
      if (!lists.length) throw new Error(errs.join(', ') || 'no search engine available');
      const top = mergeHits(lists, deep ? 8 : 5);
      const docs = await Promise.all(top.map(async (h): Promise<Doc> => {
        const page = await pages(h.url, signal).catch(() => null);
        const text = page && page.text.length >= 200 ? page.text : sanitizeExternal(h.snippet).text;
        return { url: h.url, title: h.title || page?.title || h.url, text, provider: h.engine, publishedAt: h.date ?? page?.date };
      }));
      return docs.filter((d) => d.text.length > 30);
    },
  };
}
export function buildProviders(env: Partial<Env>): SourceProvider[] {
  const list = [makeWebProvider(makeEngines(env))];
  if (env.CURATED_SOURCES === 'true') list.push(...CURATED_PROVIDERS);
  return list;
}
