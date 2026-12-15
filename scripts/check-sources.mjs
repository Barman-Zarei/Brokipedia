// Run on YOUR machine (needs internet):  node scripts/check-sources.mjs
// Fetches every configured feed and prints which ones work. Remove dead lines from FEED_LINES in src/research/providers.ts.
import { readFileSync } from 'node:fs';
const src = readFileSync('src/research/providers.ts', 'utf8');
const lines = src.match(/const FEED_LINES = `([\s\S]*?)`;/)[1].trim().split('\n').map((l) => l.split('|'));
let ok = 0; const bad = [];
await Promise.all(lines.map(async ([cat, name, url]) => {
  try { const r = await fetch(url, { headers: { 'User-Agent': 'Brokipedia/1.0' }, signal: AbortSignal.timeout(10000) });
    const t = await r.text(); if (r.ok && /<(item|entry)[\s>]/.test(t)) ok++; else bad.push(`${name} -> HTTP ${r.status}${r.ok ? ' (no items)' : ''}  ${url}`);
  } catch (e) { bad.push(`${name} -> ${e.name}  ${url}`); }
}));
console.log(`${ok}/${lines.length} feeds OK`); bad.sort().forEach((b) => console.log('FAIL', b));
