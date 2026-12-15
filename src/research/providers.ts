import type { Doc } from '../types';
import { isSafeUrl, sanitizeExternal } from '../security';

export interface SourceProvider {
  name: string;
  kind?: 'api' | 'feed';
  /** quick-mode providers run in both modes; the rest only in deep mode (feeds also run for time-sensitive questions) */
  quick: boolean;
  search(query: string, lang: string, signal: AbortSignal, opts?: { deep?: boolean }): Promise<Doc[]>;
}
const UA = { 'User-Agent': 'Brokipedia/1.0 (research assistant)' };
async function getText(url: string, signal: AbortSignal) {
  if (!isSafeUrl(url)) throw new Error('unsafe url');
  const r = await fetch(url, { signal, headers: UA });
  if (!r.ok) throw new Error(`${url} -> ${r.status}`);
  return r.text();
}
const getJson = async (url: string, signal: AbortSignal) => JSON.parse(await getText(url, signal));
const tag = (xml: string, t: string) => xml.match(new RegExp(`<${t}(?:\\s[^>]*)?>([\\s\\S]*?)</${t}>`))?.[1]?.trim() ?? '';
const unCdata = (s: string) => s.replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/, '$1');
const secs = (d?: string | number) => { const t = typeof d === 'number' ? d : d ? Date.parse(d) : NaN; return Number.isFinite(t) ? Math.floor(t / 1000) : undefined; };
const clean = (s: string) => sanitizeExternal(s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')).text;
const enc = encodeURIComponent;

export const wikipedia: SourceProvider = {
  name: 'wikipedia', kind: 'api', quick: true,
  async search(q, lang, signal) {
    const langs = [...new Set([/^[a-z]{2,3}$/.test(lang) ? lang : 'en', 'en'])];
    const one = async (l: string) => {
      const j: any = await getJson(`https://${l}.wikipedia.org/w/api.php?action=query&generator=search&gsrsearch=${enc(q)}&gsrlimit=3&prop=extracts|info&exintro=1&explaintext=1&exlimit=3&inprop=url&format=json`, signal);
      return Object.values<any>(j.query?.pages ?? {}).map((p) => ({ url: p.fullurl, title: p.title, provider: 'wikipedia', text: clean(p.extract ?? ''), publishedAt: secs(p.touched) }));
    };
    return (await Promise.all(langs.map((l) => one(l).catch(() => [] as Doc[])))).flat().filter((d) => d.url && d.text);
  },
};
export const arxiv: SourceProvider = {
  name: 'arxiv', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const xml = await getText(`https://export.arxiv.org/api/query?search_query=all:${enc(q)}&max_results=3&sortBy=relevance`, signal);
    return [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)].map((m) => ({
      url: tag(m[1], 'id').replace('http://', 'https://'), title: tag(m[1], 'title').replace(/\s+/g, ' '), provider: 'arxiv',
      text: clean(tag(m[1], 'summary')), publishedAt: secs(tag(m[1], 'published')),
    })).filter((d) => d.url && d.text);
  },
};
export const pubmed: SourceProvider = {
  name: 'pubmed', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const s: any = await getJson(`https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&retmode=json&retmax=3&term=${enc(q)}`, signal);
    const ids: string[] = s.esearchresult?.idlist ?? [];
    if (!ids.length) return [];
    const xml = await getText(`https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&retmode=xml&id=${ids.join(',')}`, signal);
    return [...xml.matchAll(/<PubmedArticle>([\s\S]*?)<\/PubmedArticle>/g)].map((m) => {
      const year = tag(m[1], 'Year');
      return { url: `https://pubmed.ncbi.nlm.nih.gov/${tag(m[1], 'PMID')}/`, title: tag(m[1], 'ArticleTitle').replace(/<[^>]+>/g, ''), provider: 'pubmed',
        text: clean(tag(m[1], 'AbstractText')), publishedAt: secs(year ? `${year}-01-01` : undefined) };
    }).filter((d) => d.text);
  },
};
export const europepmc: SourceProvider = {
  name: 'europepmc', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://www.ebi.ac.uk/europepmc/webservices/rest/search?query=${enc(q)}&format=json&resultType=core&pageSize=3`, signal);
    return (j.resultList?.result ?? []).map((r: any) => ({ url: `https://europepmc.org/article/${r.source}/${r.id}`, title: r.title ?? '', provider: 'europepmc',
      text: clean(r.abstractText ?? ''), publishedAt: secs(r.pubYear ? `${r.pubYear}-01-01` : undefined) })).filter((d: Doc) => d.text);
  },
};
export const openalex: SourceProvider = {
  name: 'openalex', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://api.openalex.org/works?search=${enc(q)}&per-page=3&select=id,title,abstract_inverted_index,publication_date,doi`, signal);
    return (j.results ?? []).map((r: any) => {
      const words: string[] = [];
      for (const [w, pos] of Object.entries<number[]>(r.abstract_inverted_index ?? {})) for (const p of pos) words[p] = w;
      return { url: r.doi ?? r.id, title: r.title ?? '', provider: 'openalex', text: clean(words.filter(Boolean).join(' ')), publishedAt: secs(r.publication_date) };
    }).filter((d: Doc) => d.url && d.text);
  },
};
export const semanticscholar: SourceProvider = {
  name: 'semanticscholar', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://api.semanticscholar.org/graph/v1/paper/search?query=${enc(q)}&limit=3&fields=title,abstract,url,year`, signal);
    return (j.data ?? []).map((r: any) => ({ url: r.url, title: r.title ?? '', provider: 'semanticscholar', text: clean(r.abstract ?? ''), publishedAt: secs(r.year ? `${r.year}-01-01` : undefined) })).filter((d: Doc) => d.url && d.text);
  },
};
export const nasa: SourceProvider = {
  name: 'nasa', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://images-api.nasa.gov/search?q=${enc(q)}&page_size=3`, signal);
    return (j.collection?.items ?? []).map((i: any) => i.data?.[0]).filter(Boolean).map((d: any) => ({
      url: `https://images.nasa.gov/details/${enc(d.nasa_id)}`, title: d.title ?? '', provider: 'nasa', text: clean(d.description ?? ''), publishedAt: secs(d.date_created) })).filter((d: Doc) => d.text);
  },
};

export const crossref: SourceProvider = {
  name: 'crossref', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://api.crossref.org/works?query=${enc(q)}&rows=3&select=title,abstract,URL,issued`, signal);
    return (j.message?.items ?? []).map((r: any) => ({ url: r.URL, title: r.title?.[0] ?? '', provider: 'crossref', text: clean(r.abstract ?? ''),
      publishedAt: secs(r.issued?.['date-parts']?.[0]?.[0] ? `${r.issued['date-parts'][0][0]}-01-01` : undefined) })).filter((d: Doc) => d.url && d.text);
  },
};
export const doaj: SourceProvider = {
  name: 'doaj', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://doaj.org/api/search/articles/${enc(q)}?pageSize=3`, signal);
    return (j.results ?? []).map((r: any) => ({ url: r.bibjson?.link?.[0]?.url ?? (r.id ? `https://doaj.org/article/${r.id}` : ''), title: r.bibjson?.title ?? '', provider: 'doaj',
      text: clean(r.bibjson?.abstract ?? ''), publishedAt: secs(r.bibjson?.year ? `${r.bibjson.year}-01-01` : undefined) })).filter((d: Doc) => d.url && d.text);
  },
};
export const clinicaltrials: SourceProvider = {
  name: 'clinicaltrials', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://clinicaltrials.gov/api/v2/studies?query.term=${enc(q)}&pageSize=3&format=json`, signal);
    return (j.studies ?? []).map((s: any) => ({ url: `https://clinicaltrials.gov/study/${s.protocolSection?.identificationModule?.nctId}`,
      title: s.protocolSection?.identificationModule?.briefTitle ?? '', provider: 'clinicaltrials', text: clean(s.protocolSection?.descriptionModule?.briefSummary ?? ''),
      publishedAt: secs(s.protocolSection?.statusModule?.lastUpdatePostDateStruct?.date) })).filter((d: Doc) => d.text && !d.url.endsWith('undefined'));
  },
};
export const inspire: SourceProvider = {
  name: 'inspirehep', kind: 'api', quick: false,
  async search(q, _l, signal) {
    const j: any = await getJson(`https://inspirehep.net/api/literature?q=${enc(q)}&size=3&fields=titles,abstracts,control_number,earliest_date`, signal);
    return (j.hits?.hits ?? []).map((h: any) => ({ url: `https://inspirehep.net/literature/${h.metadata?.control_number}`, title: h.metadata?.titles?.[0]?.title ?? '', provider: 'inspirehep',
      text: clean(h.metadata?.abstracts?.[0]?.value ?? ''), publishedAt: secs(h.metadata?.earliest_date) })).filter((d: Doc) => d.text);
  },
};

// ---------- RSS/Atom feeds (official, permitted syndication) ----------
export type FeedCat = 'general' | 'world' | 'science' | 'health' | 'tech' | 'business' | 'fa';
export interface FeedDef { name: string; url: string; cat: FeedCat }
/** "cat|name|url". Feeds are fetched at runtime; any that fail are reported, skipped, and backed off automatically. Add lines freely. */
const FEED_LINES = `
world|BBC News|https://feeds.bbci.co.uk/news/rss.xml
world|BBC World|https://feeds.bbci.co.uk/news/world/rss.xml
world|BBC Africa|https://feeds.bbci.co.uk/news/world/africa/rss.xml
world|BBC Asia|https://feeds.bbci.co.uk/news/world/asia/rss.xml
world|BBC Europe|https://feeds.bbci.co.uk/news/world/europe/rss.xml
world|BBC Latin America|https://feeds.bbci.co.uk/news/world/latin_america/rss.xml
world|BBC Middle East|https://feeds.bbci.co.uk/news/world/middle_east/rss.xml
world|BBC US & Canada|https://feeds.bbci.co.uk/news/world/us_and_canada/rss.xml
science|BBC Science|https://feeds.bbci.co.uk/news/science_and_environment/rss.xml
health|BBC Health|https://feeds.bbci.co.uk/news/health/rss.xml
tech|BBC Technology|https://feeds.bbci.co.uk/news/technology/rss.xml
business|BBC Business|https://feeds.bbci.co.uk/news/business/rss.xml
world|BBC Education|https://feeds.bbci.co.uk/news/education/rss.xml
fa|BBC Persian|https://feeds.bbci.co.uk/persian/rss.xml
world|Guardian World|https://www.theguardian.com/world/rss
world|Guardian US|https://www.theguardian.com/us-news/rss
science|Guardian Science|https://www.theguardian.com/science/rss
science|Guardian Environment|https://www.theguardian.com/environment/rss
tech|Guardian Technology|https://www.theguardian.com/technology/rss
business|Guardian Business|https://www.theguardian.com/uk/business/rss
world|Guardian Global Development|https://www.theguardian.com/global-development/rss
world|NYT Home|https://rss.nytimes.com/services/xml/rss/nyt/HomePage.xml
world|NYT World|https://rss.nytimes.com/services/xml/rss/nyt/World.xml
world|NYT Middle East|https://rss.nytimes.com/services/xml/rss/nyt/MiddleEast.xml
world|NYT Asia Pacific|https://rss.nytimes.com/services/xml/rss/nyt/AsiaPacific.xml
world|NYT Europe|https://rss.nytimes.com/services/xml/rss/nyt/Europe.xml
world|NYT Africa|https://rss.nytimes.com/services/xml/rss/nyt/Africa.xml
world|NYT Americas|https://rss.nytimes.com/services/xml/rss/nyt/Americas.xml
science|NYT Science|https://rss.nytimes.com/services/xml/rss/nyt/Science.xml
science|NYT Space|https://rss.nytimes.com/services/xml/rss/nyt/Space.xml
science|NYT Climate|https://rss.nytimes.com/services/xml/rss/nyt/Climate.xml
health|NYT Health|https://rss.nytimes.com/services/xml/rss/nyt/Health.xml
tech|NYT Technology|https://rss.nytimes.com/services/xml/rss/nyt/Technology.xml
business|NYT Business|https://rss.nytimes.com/services/xml/rss/nyt/Business.xml
business|NYT Economy|https://rss.nytimes.com/services/xml/rss/nyt/Economy.xml
world|NPR News|https://feeds.npr.org/1001/rss.xml
world|NPR World|https://feeds.npr.org/1004/rss.xml
business|NPR Business|https://feeds.npr.org/1006/rss.xml
science|NPR Science|https://feeds.npr.org/1007/rss.xml
health|NPR Health|https://feeds.npr.org/1128/rss.xml
tech|NPR Technology|https://feeds.npr.org/1019/rss.xml
world|Al Jazeera|https://www.aljazeera.com/xml/rss/all.xml
world|DW|https://rss.dw.com/rdf/rss-en-all
fa|DW Persian|https://rss.dw.com/xml/rss-fa-all
world|France 24|https://www.france24.com/en/rss
fa|France 24 Persian|https://www.france24.com/fa/rss
world|Euronews|https://www.euronews.com/rss?format=mrss
fa|Euronews Persian|https://parsi.euronews.com/rss
world|CNN Top|https://rss.cnn.com/rss/edition.rss
world|CNN World|https://rss.cnn.com/rss/edition_world.rss
tech|CNN Technology|https://rss.cnn.com/rss/edition_technology.rss
science|CNN Space & Science|https://rss.cnn.com/rss/edition_space.rss
world|Sky News|https://feeds.skynews.com/feeds/rss/home.xml
world|Sky News World|https://feeds.skynews.com/feeds/rss/world.xml
tech|Sky News Technology|https://feeds.skynews.com/feeds/rss/technology.xml
business|Sky News Business|https://feeds.skynews.com/feeds/rss/business.xml
world|ABC Australia|https://www.abc.net.au/news/feed/51120/rss.xml
world|CBC Top Stories|https://www.cbc.ca/webfeed/rss/rss-topstories
world|CBC World|https://www.cbc.ca/webfeed/rss/rss-world
health|CBC Health|https://www.cbc.ca/webfeed/rss/rss-health
tech|CBC Technology|https://www.cbc.ca/webfeed/rss/rss-technology
world|Washington Post World|https://feeds.washingtonpost.com/rss/world
tech|Washington Post Technology|https://feeds.washingtonpost.com/rss/business/technology
world|The Economist International|https://www.economist.com/international/rss.xml
science|The Economist Science|https://www.economist.com/science-and-technology/rss.xml
business|The Economist Finance|https://www.economist.com/finance-and-economics/rss.xml
world|The Hindu International|https://www.thehindu.com/news/international/feeder/default.rss
world|Japan Times|https://www.japantimes.co.jp/feed/
world|Straits Times World|https://www.straitstimes.com/news/world/rss.xml
world|Time|https://time.com/feed/
world|UN News|https://news.un.org/feed/subscribe/en/news/all/rss.xml
fa|UN News Persian|https://news.un.org/feed/subscribe/fa/news/all/rss.xml
health|WHO News|https://www.who.int/rss-feeds/news-english.xml
health|CDC Newsroom|https://tools.cdc.gov/api/v2/resources/media/132608.rss
health|NIH News|https://www.nih.gov/news-events/feed.xml
health|FDA Press Releases|https://www.fda.gov/about-fda/contact-fda/stay-informed/rss-feeds/press-releases/rss.xml
health|The Lancet|https://www.thelancet.com/rssfeed/lancet_current.xml
health|NEJM|https://www.nejm.org/action/showFeed?jc=nejm&type=etoc&feed=rss
health|BMJ|https://www.bmj.com/rss/recent.xml
science|Nature|https://www.nature.com/nature.rss
science|Nature Communications|https://www.nature.com/ncomms.rss
health|Nature Medicine|https://www.nature.com/nm.rss
science|Nature Physics|https://www.nature.com/nphys.rss
science|Science News (AAAS)|https://www.science.org/rss/news_current.xml
science|PNAS|https://www.pnas.org/action/showFeed?type=etoc&feed=rss&jc=pnas
science|NASA|https://www.nasa.gov/feed/
science|NASA News Releases|https://www.nasa.gov/news-release/feed/
science|NASA Science|https://science.nasa.gov/feed/
science|CERN|https://home.cern/api/news/news/feed.rss
science|IAEA|https://www.iaea.org/feeds/topnews
science|MIT News|https://news.mit.edu/rss/feed
science|Stanford News|https://news.stanford.edu/feed/
science|Harvard Gazette|https://news.harvard.edu/gazette/feed/
science|UC Berkeley News|https://news.berkeley.edu/feed/
science|ScienceDaily|https://www.sciencedaily.com/rss/all.xml
science|Phys.org|https://phys.org/rss-feed/
science|EurekAlert|https://www.eurekalert.org/rss.xml
science|Scientific American|https://www.scientificamerican.com/platform/syndication/rss/
science|Quanta Magazine|https://api.quantamagazine.org/feed/
science|New Scientist|https://www.newscientist.com/feed/home/
science|Space.com|https://www.space.com/feeds/all
science|Live Science|https://www.livescience.com/feeds/all
science|Smithsonian|https://www.smithsonianmag.com/rss/latest_articles/
science|The Conversation|https://theconversation.com/global/articles.atom
science|Popular Science|https://www.popsci.com/feed/
tech|Ars Technica|https://feeds.arstechnica.com/arstechnica/index
tech|The Verge|https://www.theverge.com/rss/index.xml
tech|MIT Technology Review|https://www.technologyreview.com/feed/
tech|Wired|https://www.wired.com/feed/rss
tech|TechCrunch|https://techcrunch.com/feed/
tech|Engadget|https://www.engadget.com/rss.xml
tech|IEEE Spectrum|https://spectrum.ieee.org/feeds/feed.rss
tech|ZDNet|https://www.zdnet.com/news/rss.xml
business|CNBC Top News|https://www.cnbc.com/id/100003114/device/rss/rss.html
business|MarketWatch|https://feeds.content.dowjones.io/public/rss/mw_topstories
business|Yahoo Finance|https://finance.yahoo.com/news/rssindex
fa|IRNA|https://www.irna.ir/rss
fa|ISNA|https://www.isna.ir/rss
fa|Mehr News|https://www.mehrnews.com/rss
fa|Radio Zamaneh|https://www.radiozamaneh.com/feed/
fa|Zoomit|https://www.zoomit.ir/feed/
fa|Digiato|https://digiato.com/feed
`;
export const FEEDS: FeedDef[] = FEED_LINES.trim().split('\n').map((l) => { const [cat, name, url] = l.split('|'); return { cat: cat as FeedCat, name, url }; });
const feedCache = new Map<string, { t: number; xml: Promise<string> }>();
export const clearCaches = () => { feedCache.clear(); memo.clear(); health.clear(); };
const STOPW = new Set(['the', 'what', 'is', 'are', 'a', 'an', 'of', 'in', 'to', 'and', 'for', 'on', 'how', 'why', 'latest', 'news', 'about']);
export function parseFeed(xml: string, feed: FeedDef): Doc[] {
  const items = [...xml.matchAll(/<(item|entry)(?:\s[^>]*)?>([\s\S]*?)<\/\1>/g)].map((m) => m[2]);
  return items.map((it) => {
    const link = unCdata(tag(it, 'link')) || it.match(/<link[^>]*href="([^"]+)"/)?.[1] || '';
    const body = unCdata(tag(it, 'description') || tag(it, 'summary') || tag(it, 'content:encoded') || tag(it, 'content'));
    return { url: link.trim(), title: clean(unCdata(tag(it, 'title'))), provider: feed.name, text: clean(`${unCdata(tag(it, 'title'))}. ${body}`), publishedAt: secs(tag(it, 'pubDate') || tag(it, 'updated') || tag(it, 'published') || tag(it, 'dc:date')) };
  }).filter((d) => d.url && isSafeUrl(d.url) && d.text.length > 20);
}
const CATS: Array<[FeedCat, RegExp]> = [
  ['science', /\b(science|scientific|research|study|physics|biology|chemistry|space|nasa|climate|quantum|dna|brain|planet|energy|universe)\b|علم|پژوهش|فضا|فیزیک|زیست|کوانتوم|سیاره/i],
  ['health', /\b(health|disease|virus|vaccine|cancer|drug|medical|medicine|hospital|covid|diabetes|who)\b|سلامت|بیماری|ویروس|واکسن|سرطان|دارو|پزشک/i],
  ['tech', /\b(tech|technology|ai|software|chip|internet|app|phone|computer|robot|cyber|gpu|openai)\b|فناوری|تکنولوژی|هوش مصنوعی|نرم.?افزار|موبایل|اینترنت/i],
  ['business', /\b(econom\w*|market|stock|price|inflation|bank|oil|gold|business|trade|currency|bitcoin)\b|اقتصاد|بازار|قیمت|دلار|طلا|بورس|تورم/i],
];
export const MAX_FEEDS_PER_REQUEST = 16;
export function pickFeeds(feeds: FeedDef[], q: string, lang: string, cap = MAX_FEEDS_PER_REQUEST): FeedDef[] {
  const want = new Set<FeedCat>(['world']);
  for (const [c, re] of CATS) if (re.test(q)) want.add(c);
  if (lang === 'fa') want.add('fa');
  const ranked = feeds.filter((f) => want.has(f.cat)).sort((a, b) => Number(b.cat !== 'world' && want.has(b.cat)) - Number(a.cat !== 'world' && want.has(a.cat)) || (lang === 'fa' ? Number(b.cat === 'fa') - Number(a.cat === 'fa') : 0));
  return ranked.slice(0, cap);
}
/** Failure back-off: after 3 consecutive failures a feed is skipped for 30 minutes (per isolate). */
const health = new Map<string, { fails: number; until: number }>();
export const feedIsDown = (url: string) => (health.get(url)?.until ?? 0) > Date.now();
function feedResult(url: string, ok: boolean) {
  if (ok) { health.delete(url); return; }
  const h = health.get(url) ?? { fails: 0, until: 0 }; h.fails++; if (h.fails >= 3) h.until = Date.now() + 30 * 60_000; health.set(url, h);
}
export function makeFeedProvider(feeds: FeedDef[] = FEEDS, cap = MAX_FEEDS_PER_REQUEST): SourceProvider {
  return {
    name: 'feeds', kind: 'feed', quick: false,
    async search(q, lang, signal) {
      const kw = (q.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).filter((w) => w.length > 2 && !STOPW.has(w));
      if (!kw.length) return [];
      const need = kw.length >= 3 ? 2 : 1;
      const chosen = pickFeeds(feeds, q, lang, cap).filter((f) => !feedIsDown(f.url));
      const all = await Promise.all(chosen.map(async (f) => {
        try {
          let e = feedCache.get(f.url);
          if (!e || Date.now() - e.t > 300_000) { e = { t: Date.now(), xml: getText(f.url, signal) }; feedCache.set(f.url, e); }
          const docs = parseFeed(await e.xml, f); feedResult(f.url, true); return docs;
        } catch { feedCache.delete(f.url); feedResult(f.url, false); return [] as Doc[]; }
      }));
      return all.flat().map((d) => ({ d, hits: kw.filter((w) => d.text.toLowerCase().includes(w)).length }))
        .filter((x) => x.hits >= need).sort((a, b) => b.hits - a.hits || (b.d.publishedAt ?? 0) - (a.d.publishedAt ?? 0)).slice(0, 5).map((x) => x.d);
    },
  };
}
/** Optional hand-picked sources (scholarly APIs + news feeds). OFF by default; enable with CURATED_SOURCES=true. */
export const CURATED_PROVIDERS: SourceProvider[] = [wikipedia, arxiv, pubmed, europepmc, openalex, semanticscholar, nasa, crossref, doaj, clinicaltrials, inspire, makeFeedProvider()];
/** Number of distinct upstream sources configured (API providers + individual feeds). */
export const SOURCE_COUNT = CURATED_PROVIDERS.filter((p) => p.kind !== 'feed').length + FEEDS.length;

// ---------- orchestration: parallel, timeout, de-duplicated and memoised ----------
const memo = new Map<string, { t: number; p: Promise<Doc[]> }>();
export async function runProviders(providers: SourceProvider[], queries: string[], lang: string, timeoutMs = 7000, maxQueries = 2, deep = false): Promise<{ docs: Doc[]; failed: string[]; errors: Record<string, string> }> {
  const ac = new AbortController(); const timer = setTimeout(() => ac.abort(), timeoutMs);
  const failed: string[] = []; const errors: Record<string, string> = {};
  const fail = (p: SourceProvider, e: unknown) => { failed.push(p.name); errors[p.name] ??= String((e as Error)?.message ?? 'error').slice(0, 160); };
  const jobs = providers.flatMap((p) => (p.kind === 'feed' ? queries.slice(0, 1) : queries.slice(0, maxQueries)).map(async (q) => {
    const key = `${p.name}|${lang}|${deep}|${q}`; const hit = memo.get(key);
    if (hit && Date.now() - hit.t < 60_000) { try { return await hit.p; } catch (e) { fail(p, e); return [] as Doc[]; } }
    const prom = p.search(q, lang, ac.signal, { deep }); memo.set(key, { t: Date.now(), p: prom });
    try { return await prom; } catch (e) { memo.delete(key); fail(p, e); return [] as Doc[]; }
  }));
  const res = (await Promise.all(jobs)).flat(); clearTimeout(timer);
  const seen = new Set<string>();
  return { docs: res.filter((d) => (seen.has(d.url) ? false : (seen.add(d.url), true))), failed: [...new Set(failed)], errors };
}
