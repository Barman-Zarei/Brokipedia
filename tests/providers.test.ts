import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FEEDS, SOURCE_COUNT, arxiv, clearCaches, clinicaltrials, crossref, doaj, europepmc, feedIsDown, inspire, makeFeedProvider, MAX_FEEDS_PER_REQUEST, nasa, openalex, parseFeed, pickFeeds, pubmed, runProviders, semanticscholar, wikipedia, CURATED_PROVIDERS } from '../src/research/providers';
import { applyFactCheck, isOutdated, verify } from '../src/verify';
import { factCheck } from '../src/factcheck';
import { MockLLM, docs, fakeEmbed, makeEnv } from './helpers';
import { ingest } from '../src/knowledge';

const ac = () => new AbortController().signal;
const routes: Record<string, (u: string) => Response | undefined> = {};
beforeEach(() => { clearCaches(); for (const k of Object.keys(routes)) delete routes[k];
  vi.stubGlobal('fetch', async (u: string) => { for (const [k, f] of Object.entries(routes)) if (u.includes(k)) { const r = f(u); if (r) return r; } return new Response('nope', { status: 404 }); }); });
afterEach(() => vi.unstubAllGlobals());
const J = (o: unknown) => new Response(JSON.stringify(o));

describe('source providers parse real response shapes (mocked network)', () => {
  it('wikipedia: searches user language + English, strips markup', async () => {
    const seen: string[] = [];
    routes['wikipedia.org'] = (u) => { seen.push(new URL(u).hostname); return J({ query: { pages: { 1: { title: 'T', fullurl: `https://${new URL(u).hostname}/wiki/T`, extract: 'Cats are <b>small</b> mammals.', touched: '2025-01-01T00:00:00Z' } } } }); };
    const r = await wikipedia.search('cat', 'fa', ac());
    expect(seen.sort()).toEqual(['en.wikipedia.org', 'fa.wikipedia.org']); expect(r).toHaveLength(2); expect(r[0].text).toBe('Cats are small mammals.');
  });
  it('arxiv, pubmed, europepmc, openalex, semanticscholar, nasa', async () => {
    routes['export.arxiv.org'] = () => new Response('<feed><entry><id>http://arxiv.org/abs/1</id><title>Paper  A</title><summary>About cats.</summary><published>2024-05-01T00:00:00Z</published></entry></feed>');
    routes['esearch.fcgi'] = () => J({ esearchresult: { idlist: ['11'] } });
    routes['efetch.fcgi'] = () => new Response('<PubmedArticleSet><PubmedArticle><PMID Version="1">11</PMID><Year>2023</Year><ArticleTitle>X <i>y</i></ArticleTitle><AbstractText>Cat study abstract.</AbstractText></PubmedArticle></PubmedArticleSet>');
    routes['europepmc'] = () => J({ resultList: { result: [{ source: 'MED', id: '5', title: 'E', abstractText: 'Europe abstract.', pubYear: '2022' }, { source: 'MED', id: '6', title: 'no abstract' }] } });
    routes['openalex'] = () => J({ results: [{ id: 'https://openalex.org/W1', doi: 'https://doi.org/10.1/x', title: 'O', abstract_inverted_index: { Cats: [0], purr: [1], loudly: [2] }, publication_date: '2024-01-01' }] });
    routes['semanticscholar'] = () => J({ data: [{ url: 'https://www.semanticscholar.org/paper/1', title: 'S', abstract: 'Semantic abstract.', year: 2021 }] });
    routes['images-api.nasa.gov'] = () => J({ collection: { items: [{ data: [{ nasa_id: 'abc 1', title: 'N', description: 'NASA description.', date_created: '2020-01-01T00:00:00Z' }] }] } });
    expect((await arxiv.search('cat', 'en', ac()))[0]).toMatchObject({ url: 'https://arxiv.org/abs/1', title: 'Paper A' });
    expect((await pubmed.search('cat', 'en', ac()))[0]).toMatchObject({ url: 'https://pubmed.ncbi.nlm.nih.gov/11/', title: 'X y', text: 'Cat study abstract.' });
    expect(await europepmc.search('cat', 'en', ac())).toHaveLength(1);
    expect((await openalex.search('cat', 'en', ac()))[0]).toMatchObject({ url: 'https://doi.org/10.1/x', text: 'Cats purr loudly' });
    expect((await semanticscholar.search('cat', 'en', ac()))[0].text).toBe('Semantic abstract.');
    expect((await nasa.search('moon', 'en', ac()))[0].url).toBe('https://images.nasa.gov/details/abc%201');
  });
  it('feeds: parses RSS+Atom, rejects unsafe links, keyword filters, survives broken feeds', async () => {
    const rss = `<rss><channel><item><title><![CDATA[Mars rover finds water]]></title><link>https://news.example.com/a</link><description>The rover found ancient water on Mars today.</description><pubDate>Mon, 01 Dec 2026 10:00:00 GMT</pubDate></item><item><title>Sports</title><link>http://insecure.example.com/b</link><description>Football match result summary text here.</description></item></channel></rss>`;
    const atom = `<feed><entry><title>Mars sample return delayed</title><link href="https://atom.example.org/x"/><summary>Mars sample return mission faces a delay next year.</summary><updated>2026-12-02T00:00:00Z</updated></entry></feed>`;
    expect(parseFeed(rss, { name: 'A', url: 'x', cat: 'world' })).toHaveLength(1);
    routes['good.rss'] = () => new Response(rss); routes['atom.xml'] = () => new Response(atom); routes['bad.xml'] = () => new Response('x', { status: 500 });
    const p = makeFeedProvider([{ name: 'A', cat: 'world', url: 'https://f.example.com/good.rss' }, { name: 'B', cat: 'world', url: 'https://f.example.com/atom.xml' }, { name: 'C', cat: 'world', url: 'https://f.example.com/bad.xml' }]);
    const r = await p.search('mars rover water', 'en', ac());
    expect(r.map((d) => d.url)).toEqual(['https://news.example.com/a']); // needs >=2 keyword hits for 3-word queries
    expect((await p.search('mars', 'en', ac())).map((d) => d.provider).sort()).toEqual(['A', 'B']);
    expect(await p.search('the of', 'en', ac())).toEqual([]);
  });
  it('registry size is reported honestly and every feed URL is https', () => {
    expect(SOURCE_COUNT).toBe(CURATED_PROVIDERS.filter((p) => p.kind !== 'feed').length + FEEDS.length);
    expect(SOURCE_COUNT).toBeGreaterThanOrEqual(100); expect(FEEDS.every((f) => f.url.startsWith('https://') && f.name && f.cat)).toBe(true);
    expect(new Set(FEEDS.map((f) => f.url)).size).toBe(FEEDS.length); expect(new Set(FEEDS.map((f) => f.name)).size).toBe(FEEDS.length);
    for (const c of ['world', 'science', 'health', 'tech', 'business', 'fa']) expect(FEEDS.some((f) => f.cat === c), c).toBe(true);
  });
  it('runProviders: parallel, dedupes by URL, reports failures, memoises identical requests', async () => {
    let calls = 0; const same = { url: 'https://a.com/1', title: 't', text: 'x', provider: 'p' };
    const ok = { name: 'ok', quick: true, search: async () => { calls++; return [same]; } };
    const ok2 = { name: 'ok2', quick: true, search: async () => [same] };
    const bad = { name: 'bad', quick: true, search: async () => { throw new Error('x'); } };
    const r = await runProviders([ok, ok2, bad], ['q'], 'en');
    expect(r.docs).toHaveLength(1); expect(r.failed).toEqual(['bad']);
    await runProviders([ok], ['q'], 'en'); expect(calls).toBe(1);
  });
  it('runProviders aborts slow providers at the timeout', async () => {
    const slow = { name: 'slow', quick: true, search: (_q: string, _l: string, s: AbortSignal) => new Promise<any>((_, rej) => s.addEventListener('abort', () => rej(new Error('aborted')))) };
    const r = await runProviders([slow], ['q'], 'en', 30); expect(r.failed).toEqual(['slow']);
  });
});

describe('more providers + feed routing', () => {
  it('crossref, doaj, clinicaltrials, inspire parse their response shapes', async () => {
    routes['api.crossref.org'] = () => J({ message: { items: [{ URL: 'https://doi.org/10.1/a', title: ['C'], abstract: '<jats:p>Crossref abstract.</jats:p>', issued: { 'date-parts': [[2020]] } }, { URL: 'https://doi.org/10.1/b', title: ['no abs'] }] } });
    routes['doaj.org'] = () => J({ results: [{ id: 'z1', bibjson: { title: 'D', abstract: 'DOAJ abstract.', year: '2021', link: [{ url: 'https://example.org/d' }] } }] });
    routes['clinicaltrials.gov'] = () => J({ studies: [{ protocolSection: { identificationModule: { nctId: 'NCT1', briefTitle: 'T' }, descriptionModule: { briefSummary: 'Trial summary.' } } }, { protocolSection: {} }] });
    routes['inspirehep.net'] = () => J({ hits: { hits: [{ metadata: { control_number: 77, titles: [{ title: 'H' }], abstracts: [{ value: 'Higgs abstract.' }], earliest_date: '2019-01-01' } }] } });
    expect((await crossref.search('x', 'en', ac()))).toHaveLength(1); expect((await doaj.search('x', 'en', ac()))[0].url).toBe('https://example.org/d');
    expect((await clinicaltrials.search('x', 'en', ac()))[0].url).toBe('https://clinicaltrials.gov/study/NCT1'); expect((await inspire.search('x', 'en', ac()))[0].url).toBe('https://inspirehep.net/literature/77');
  });
  it('picks relevant, capped feed subsets by topic and language', () => {
    expect(pickFeeds(FEEDS, 'new cancer vaccine trial', 'en').some((f) => f.cat === 'health')).toBe(true);
    expect(pickFeeds(FEEDS, 'قیمت دلار امروز', 'fa').some((f) => f.cat === 'fa')).toBe(true);
    expect(pickFeeds(FEEDS, 'quantum physics discovery', 'en')[0].cat).toBe('science');
    expect(pickFeeds(FEEDS, 'anything', 'en').length).toBeLessThanOrEqual(MAX_FEEDS_PER_REQUEST);
    expect(pickFeeds(FEEDS, 'قیمت دلار', 'fa').length).toBeLessThanOrEqual(MAX_FEEDS_PER_REQUEST);
  });
  it('backs off feeds that keep failing', async () => {
    let n = 0; routes['dead.example.com'] = () => { n++; return new Response('x', { status: 500 }); };
    const p = makeFeedProvider([{ name: 'D', cat: 'world', url: 'https://dead.example.com/f.xml' }]);
    for (let i = 0; i < 5; i++) { clearFeedXmlOnly(); await p.search('mars rover', 'en', ac()); }
    expect(feedIsDown('https://dead.example.com/f.xml')).toBe(true); expect(n).toBe(3);
  });
});
function clearFeedXmlOnly() { /* feedCache entries for failures are already dropped */ }

describe('verification: outdated, opinions, LLM contradiction check', () => {
  it('flags outdated sources only for time-sensitive questions', () => {
    const d = { url: 'https://a.com', title: '', text: '', provider: '', publishedAt: 1_000_000 };
    expect(isOutdated(d, true, 1_000_000 + 400 * 86400)).toBe(true); expect(isOutdated(d, false, 1_000_000 + 400 * 86400)).toBe(false);
    expect(isOutdated({ ...d, publishedAt: undefined }, true)).toBe(false);
  });
  it('factCheck validates model output and applyFactCheck lowers confidence', async () => {
    const v = verify(docs(2), ['cat']); expect(v.claims.length).toBeGreaterThanOrEqual(2);
    const bad = { chat: async () => 'not json', stream: async function* () {} } as any;
    expect(await factCheck(bad, v.claims)).toEqual({ opinions: [], conflicts: [] });
    const wild = { chat: async () => JSON.stringify({ opinions: [0, 99, 'x'], conflicts: [[0, 1], [0, 0], [5, 99]] }), stream: async function* () {} } as any;
    const fc = await factCheck(wild, v.claims); expect(fc.opinions).toEqual([0]); expect(fc.conflicts).toEqual([[0, 1]]);
    const out = applyFactCheck(v, fc); expect(out.confidence).toBeLessThan(v.confidence); expect(out.opinions).toHaveLength(1);
    expect(out.conflicts.length).toBeGreaterThanOrEqual(v.conflicts.length);
  });
});

describe('R2 snapshot storage (optional binding)', () => {
  it('stores full text in R2 and an excerpt in D1 when R2 is bound', async () => {
    const { env } = await makeEnv(); const put: Record<string, string> = {}; (env as any).R2 = { put: async (k: string, v: string) => { put[k] = v; } };
    const d = docs(1); d[0].text = 'The domestic cat is a small carnivorous mammal. ' + 'More cat facts here. '.repeat(300);
    const res = await ingest(env, fakeEmbed(), { topic: 'cat', docs: d, confidence: 0.5, independentDomains: 1, timeSensitive: false, keywords: ['cat'] });
    expect(Object.keys(put)).toHaveLength(1); expect(Object.values(put)[0]).toBe(d[0].text);
    expect((await env.DB.prepare('SELECT LENGTH(text) n FROM source_snapshots').first<any>()).n).toBe(2000); expect(res.stored).toBeGreaterThan(0);
  });
});
