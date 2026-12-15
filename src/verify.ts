import type { Doc } from './types';

const TIER: Array<[RegExp, number]> = [
  [/(^|\.)pubmed\.ncbi\.nlm\.nih\.gov$|(^|\.)nih\.gov$|(^|\.)nasa\.gov$|(^|\.)who\.int$|nature\.com$|science\.org$|thelancet\.com$|nejm\.org$|bmj\.com$|pnas\.org$|cern\.ch$|iaea\.org$|un\.org$|clinicaltrials\.gov$|esa\.int$/, 0.92],
  [/\.gov(\.[a-z]{2})?$|\.edu$|\.ac\.[a-z]{2}$|(^|\.)arxiv\.org$/, 0.8],
  [/wikipedia\.org$|britannica\.com$|europepmc\.org$|openalex\.org$|semanticscholar\.org$|doi\.org$|doaj\.org$|inspirehep\.net$|eurekalert\.org$|quantamagazine\.org$|scientificamerican\.com$|newscientist\.com$|theconversation\.com$|smithsonianmag\.com$/, 0.75],
  [/(^|\.)(bbc\.co\.uk|bbc\.com|theguardian\.com|nytimes\.com|npr\.org|aljazeera\.com|dw\.com|france24\.com|sciencedaily\.com|phys\.org|arstechnica\.com|technologyreview\.com|cnn\.com|skynews\.com|abc\.net\.au|cbc\.ca|washingtonpost\.com|economist\.com|time\.com|euronews\.com|thehindu\.com|japantimes\.co\.jp|straitstimes\.com|techcrunch\.com|ieee\.org|space\.com|livescience\.com|wired\.com|theverge\.com|engadget\.com|zdnet\.com|cnbc\.com|marketwatch\.com|popsci\.com|radiozamaneh\.com)$/, 0.72],
];
export const domainOf = (url: string) => { try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return ''; } };
export function credibility(url: string) {
  const d = domainOf(url); return TIER.find(([re]) => re.test(d))?.[1] ?? 0.45;
}
const STOP = new Set(['the', 'a', 'an', 'of', 'in', 'is', 'and', 'to', 'for', 'on', 'از', 'به', 'در', 'که', 'را', 'این', 'با', 'و']);
export const tokens = (s: string) => s.toLowerCase().match(/[\p{L}\p{N}]+/gu)?.filter((t) => !STOP.has(t) && t.length > 1) ?? [];
const numbersIn = (s: string) => new Set(s.match(/\d[\d,.]*/g)?.map((n) => n.replace(/[,]/g, '')) ?? []);

export interface Claim { text: string; url: string; domain: string }
export interface Verification { confidence: number; independentDomains: number; conflicts: Array<{ a: Claim; b: Claim }>; claims: Claim[]; opinions?: Claim[] }

export function extractClaims(docs: Doc[], keywords: string[], perDoc = 3): Claim[] {
  const kw = new Set(keywords.flatMap(tokens));
  return docs.flatMap((d) => d.text.split(/(?<=[.!?؟])\s+/).map((s) => s.trim()).filter((s) => s.length > 30 && s.length < 400)
    .map((s) => ({ s, score: tokens(s).filter((t) => kw.has(t)).length }))
    .sort((x, y) => y.score - x.score).slice(0, perDoc).filter((x) => x.score > 0 || kw.size === 0)
    .map((x) => ({ text: x.s, url: d.url, domain: domainOf(d.url) })));
}
/** Heuristic conflict detection: claims from different domains that share topic words but state different numbers. */
export function detectConflicts(claims: Claim[]) {
  const out: Array<{ a: Claim; b: Claim }> = [];
  for (let i = 0; i < claims.length; i++) for (let j = i + 1; j < claims.length; j++) {
    const a = claims[i], b = claims[j];
    if (a.domain === b.domain) continue;
    const ta = new Set(tokens(a.text)); const shared = tokens(b.text).filter((t) => ta.has(t) && !/^\d/.test(t));
    if (shared.length < 3) continue;
    const na = numbersIn(a.text), nb = numbersIn(b.text);
    if (na.size && nb.size && ![...na].some((n) => nb.has(n))) out.push({ a, b });
  }
  return out;
}
export function verify(docs: Doc[], keywords: string[]): Verification {
  const claims = extractClaims(docs, keywords);
  const byDomain = new Map<string, number>();
  for (const d of docs) byDomain.set(domainOf(d.url), Math.max(byDomain.get(domainOf(d.url)) ?? 0, credibility(d.url)));
  const conflicts = detectConflicts(claims);
  // noisy-OR over independent domains, penalised per conflict
  let miss = 1; for (const c of byDomain.values()) miss *= 1 - c * 0.8;
  const confidence = Math.max(0, Math.min(1, (1 - miss) - Math.min(0.4, conflicts.length * 0.15)));
  return { confidence: Number(confidence.toFixed(3)), independentDomains: byDomain.size, conflicts, claims };
}
/** Outdated = time-sensitive question and the source is older than maxAgeDays (sources with no date are not flagged). */
export function isOutdated(d: Doc, needsFresh: boolean, nowSec = Date.now() / 1000, maxAgeDays = 365) {
  return needsFresh && !!d.publishedAt && nowSec - d.publishedAt > maxAgeDays * 86400;
}
/** Merges an LLM fact-check (opinion/contradiction labels by claim index) into a heuristic verification. */
export function applyFactCheck(v: Verification, fc: { opinions: number[]; conflicts: Array<[number, number]> }): Verification {
  const known = new Set(v.conflicts.map((c) => `${c.a.text}|${c.b.text}`));
  const extra = fc.conflicts.filter(([i, j]) => v.claims[i] && v.claims[j] && v.claims[i].domain !== v.claims[j].domain)
    .map(([i, j]) => ({ a: v.claims[i], b: v.claims[j] })).filter((c) => !known.has(`${c.a.text}|${c.b.text}`) && !known.has(`${c.b.text}|${c.a.text}`));
  const opinions = fc.opinions.map((i) => v.claims[i]).filter(Boolean);
  const confidence = Math.max(0, v.confidence - extra.length * 0.15 - Math.min(0.15, opinions.length * 0.05));
  return { ...v, conflicts: [...v.conflicts, ...extra], opinions, confidence: Number(confidence.toFixed(3)) };
}
export const isVerified = (v: Verification) => v.independentDomains >= 2 && v.confidence >= 0.8 && v.conflicts.length === 0;
