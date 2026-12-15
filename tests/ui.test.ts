import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { JSDOM } from 'jsdom';
import worker from '../src/index';
import { INDEX_HTML, CSP } from '../src/ui.generated';
import { FONT_B64 } from '../src/font.generated';
import { makeEnv } from './helpers';

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const sse = (ev: Array<[string, unknown]>) => ev.map(([e, d]) => `event: ${e}\ndata: ${JSON.stringify(d)}\n\n`).join('');
function stream(text: string) {
  const bytes = new TextEncoder().encode(text); let done = false;
  return { getReader: () => ({ read: async () => (done ? { done: true, value: undefined } : ((done = true), { done: false, value: bytes })) }) };
}
async function openApp(askEvents: string, status = 200) {
  const calls: string[] = [];
  const dom = new JSDOM(INDEX_HTML, { runScripts: 'dangerously', url: 'https://app.test/', pretendToBeVisual: true, beforeParse(w: any) {
    w.TextDecoder = TextDecoder; w.matchMedia = () => ({ matches: false, addEventListener() {} });
    w.fetch = async (u: string, init: any) => { calls.push(`${init?.method ?? 'GET'} ${u}`);
      if (u === '/api/auth/guest') return { ok: true, status: 200, json: async () => ({ token: 'tkn' }) };
      if (u === '/api/settings') return { ok: true, status: 200, json: async () => ({ theme: 'dark', default_mode: 'deep' }) };
      if (u === '/api/conversations') return { ok: true, status: 200, json: async () => [{ id: 'c1', title: 'Old <b>chat</b>' }] };
      if (u === '/api/ask') return { ok: status === 200, status, body: stream(askEvents), json: async () => ({}) };
      return { ok: false, status: 404, json: async () => ({}) }; };
  } });
  await tick(); return { dom, doc: dom.window.document, w: dom.window as any, calls };
}
const ask = async (doc: Document, w: any, q = 'سؤال تست') => { (doc.querySelector('#q') as HTMLTextAreaElement).value = q; (doc.querySelector('#go') as HTMLElement).click(); await tick(80); };

describe('served UI + security headers', () => {
  it('serves HTML with a CSP whose script hash matches the inline script', async () => {
    const { env } = await makeEnv(); const res = await worker.fetch(new Request('https://x.test/'), env, {} as any);
    expect(res.headers.get('content-type')).toContain('text/html'); expect(res.headers.get('content-security-policy')).toBe(CSP);
    const inline = [...INDEX_HTML.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => `'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`);
    expect(inline).toHaveLength(1); expect(CSP).toContain(inline[0]); expect(CSP.match(/script-src[^;]*/)![0]).not.toContain('unsafe'); expect(CSP.match(/style-src [^;]*/)![0]).not.toContain('unsafe'); expect(CSP).toContain("default-src 'none'");
    expect(INDEX_HTML).not.toMatch(/\son(click|error|load)=/i); // no inline handlers (would be blocked by CSP)
    expect((await worker.fetch(new Request('https://x.test/secret'), env, {} as any)).status).toBe(404);
    expect((await worker.fetch(new Request('https://x.test/', { method: 'POST' }), env, {} as any)).status).toBe(404);
  });
  it('serves the embedded font with long cache', async () => {
    const { env } = await makeEnv(); const res = await worker.fetch(new Request('https://x.test/fonts/vazirmatn.woff2'), env, {} as any);
    const buf = new Uint8Array(await res.arrayBuffer());
    expect(res.headers.get('content-type')).toBe('font/woff2'); expect(res.headers.get('cache-control')).toContain('immutable');
    expect(String.fromCharCode(...buf.slice(0, 4))).toBe('wOF2'); expect(buf.length).toBe(Buffer.from(FONT_B64, 'base64').length);
  });
  it('API responses carry no-store + nosniff', async () => {
    const { env } = await makeEnv(); const r = await worker.fetch(new Request('https://x.test/api/health'), env, {} as any);
    expect(r.headers.get('cache-control')).toBe('no-store'); expect(r.headers.get('x-content-type-options')).toBe('nosniff');
  });
});

describe('front-end behaviour (jsdom)', () => {
  it('logs in as guest, applies saved settings, renders streamed answer with sources and badges', async () => {
    const { doc, calls, w } = await openApp(sse([['meta', { conversationId: 'c1' }], ['stage', { id: 'understand' }], ['stage', { id: 'research' }],
      ['sources', [{ url: 'https://en.wikipedia.org/wiki/Cat', title: 'Cat', provider: 'wikipedia', credibility: 0.7 }]],
      ['token', { text: '## عنوان\n\nگربه [1] **پستاندار** است.\n\n- یک\n- دو\n\n| a | b |\n|---|---|\n| 1 | 2 |' }], ['followups', ['بعدی؟']],
      ['done', { confidence: 0.9, cached: false, conflicts: 0 }]]));
    expect(calls).toContain('POST /api/auth/guest'); expect(doc.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(doc.querySelector('#mD')!.getAttribute('aria-pressed')).toBe('true');
    await ask(doc, w);
    expect(doc.querySelector('.ans h3')?.textContent).toBe('عنوان'); expect(doc.querySelector('.ans b')?.textContent).toBe('پستاندار');
    expect(doc.querySelectorAll('.ans li')).toHaveLength(2); expect(doc.querySelector('.ans table th')?.textContent).toBe('a');
    expect(doc.querySelector('.ans sup a')?.getAttribute('href')).toBe('#s1'); expect(doc.querySelectorAll('.src')).toHaveLength(1);
    expect(doc.querySelector('.badge.hi')?.textContent).toContain('90%'); expect(doc.querySelectorAll('.trail li')).toHaveLength(2);
    expect(doc.querySelectorAll('.fu .chip')).toHaveLength(1); expect(doc.querySelectorAll('.act button')).toHaveLength(2);
  });
  it('is XSS-safe: model output and source metadata are escaped, only https links are linkified', async () => {
    const evil = '<img src=x onerror=alert(1)> <script>window.pwn=1</script> [a](javascript:alert(1)) [b](https://ok.example/x) `<i>` ';
    const { doc, w } = await openApp(sse([['sources', [{ url: 'https://e.com/"><script>1</script>', title: '<img src=x onerror=1>', provider: '<b>p</b>', credibility: 0.5 }]],
      ['token', { text: evil }], ['done', { confidence: 0.5 }]]));
    await ask(doc, w, '<img src=x onerror=alert(2)>');
    expect(doc.querySelectorAll('img')).toHaveLength(0); expect(doc.querySelectorAll('.qa script, .ans script')).toHaveLength(0); expect(w.pwn).toBeUndefined();
    expect([...doc.querySelectorAll('a')].some((a) => a.getAttribute('href')!.startsWith('javascript'))).toBe(false);
    const ok = [...doc.querySelectorAll('.ans a')].find((a) => a.getAttribute('href') === 'https://ok.example/x')!; expect(ok.getAttribute('rel')).toContain('noopener');
    expect(doc.querySelector('.q')!.innerHTML).toContain('&lt;img');
  });
  it('shows a readable error on failures and on rate limiting', async () => {
    const a = await openApp('', 500); await ask(a.doc, a.w); expect(a.doc.querySelector('.warn')!.textContent!.length).toBeGreaterThan(5); expect(a.doc.querySelector('.ans')!.hasAttribute('hidden')).toBe(true);
    const b = await openApp('', 429); await ask(b.doc, b.w); expect(b.doc.querySelector('.warn')!.textContent).toMatch(/Too many|زیاد/);
  });
  it('shows the specific reason when the AI model is retired or the key is wrong', async () => {
    const a = await openApp(sse([['stage', { id: 'understand' }], ['error', { message: 'internal_error', code: 'llm_model' }]])); await ask(a.doc, a.w);
    expect(a.doc.querySelector('.warn')!.textContent).toContain('GROQ_MODEL');
    const b = await openApp(sse([['error', { message: 'internal_error', code: 'llm_auth' }]])); await ask(b.doc, b.w);
    expect(b.doc.querySelector('.warn')!.textContent).toContain('GROQ_API_KEY');
    const s = await openApp(sse([['error', { message: 'search_failed', code: 'search_failed', detail: 'tavily:401' }]])); await ask(s.doc, s.w);
    expect(s.doc.querySelector('.warn')!.textContent).toMatch(/TAVILY_API_KEY[\s\S]*\[tavily:401\]/);
    const c = await openApp(sse([['error', { message: 'internal_error', code: 'internal_error' }]])); await ask(c.doc, c.w);
    expect(c.doc.querySelector('.warn')!.textContent!.length).toBeGreaterThan(5);
  });
  it('history lists conversations with escaped titles', async () => {
    const { doc } = await openApp(''); (doc.querySelector('#bHist') as HTMLElement).click(); await tick();
    expect(doc.querySelector('#hist')!.classList.contains('open')).toBe(true); expect(doc.querySelector('#histList .o')!.textContent).toBe('Old <b>chat</b>'); expect(doc.querySelectorAll('#histList b')).toHaveLength(0);
  });
});
