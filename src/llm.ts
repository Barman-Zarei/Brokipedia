export interface ChatMsg { role: 'system' | 'user' | 'assistant'; content: string }
export interface LLMProvider {
  chat(messages: ChatMsg[], opts?: { json?: boolean; maxTokens?: number; temperature?: number }): Promise<string>;
  stream(messages: ChatMsg[], opts?: { maxTokens?: number; temperature?: number }): AsyncGenerator<string>;
}

/** Error with a machine-readable kind so the UI can tell the owner what to fix (never includes keys). */
export class LLMError extends Error {
  constructor(public status: number, public kind: 'llm_auth' | 'llm_model' | 'llm_rate' | 'llm_network' | 'llm_error', message: string) { super(message); }
}
/** Groq retires models regularly (llama-3.3-70b-versatile shut down on 2026-08-16). The first entry is tried first; the rest are automatic fallbacks. */
export const GROQ_MODELS = ['openai/gpt-oss-120b', 'qwen/qwen3.6-27b', 'openai/gpt-oss-20b'];
const MODEL_GONE = new Set(['model_decommissioned', 'model_not_found', 'model_not_active']);
let goodModel: string | undefined; // remembered per isolate once a model has worked
export const _resetGoodModel = () => { goodModel = undefined; };
export const currentModel = () => goodModel;
/** Keys pasted into dashboards often carry spaces, newlines or quotes; strip them and check the rest is plain ASCII. */
export const cleanKey = (k: string | undefined) => (k ?? '').trim().replace(/^["']+|["']+$/g, '').trim();
export const keyLooksValid = (k: string | undefined) => /^[\x21-\x7E]{20,}$/.test(cleanKey(k));

export const stripThink = (s: string) => s.replace(/<think>[\s\S]*?<\/think>/g, '').trim();
export async function* filterThink(src: AsyncGenerator<string>): AsyncGenerator<string> {
  let buf = ''; let inThink = false;
  const OPEN = '<think>', CLOSE = '</think>';
  const partial = (s: string, tag: string) => { for (let n = Math.min(tag.length - 1, s.length); n > 0; n--) if (s.endsWith(tag.slice(0, n))) return n; return 0; };
  for await (const t of src) {
    buf += t;
    for (;;) {
      if (!inThink) {
        const i = buf.indexOf(OPEN);
        if (i >= 0) { if (i) yield buf.slice(0, i); buf = buf.slice(i + OPEN.length); inThink = true; continue; }
        const k = partial(buf, OPEN); const out = buf.slice(0, buf.length - k); if (out) yield out; buf = buf.slice(buf.length - k); break;
      } else {
        const i = buf.indexOf(CLOSE);
        if (i >= 0) { buf = buf.slice(i + CLOSE.length).replace(/^\s+/, ''); inThink = false; continue; }
        buf = buf.slice(Math.max(0, buf.length - (CLOSE.length - 1))); break;
      }
    }
  }
  if (!inThink && buf) yield buf;
}

/** Groq (OpenAI-compatible). Set GROQ_MODEL to prefer a model; fallbacks keep the app alive when a model is retired. */
export class GroqProvider implements LLMProvider {
  private models: string[];
  private apiKey: string;
  // NOTE: never keep the global `fetch` itself as a property: calling it as `this.fetcher()` throws
  // "Illegal invocation" in Cloudflare Workers (it was mislabelled as a network error). Always use a wrapper.
  constructor(apiKey: string, model?: string, private fetcher: typeof fetch = (input, init) => fetch(input, init), private baseUrl = 'https://api.groq.com/openai/v1') {
    this.apiKey = cleanKey(apiKey);
    this.models = [...new Set([model, ...GROQ_MODELS].filter((m): m is string => !!m))];
  }
  private async call(messages: ChatMsg[], body: Record<string, unknown>, maxTokens: number) {
    const order = goodModel && this.models.includes(goodModel) ? [goodModel, ...this.models.filter((m) => m !== goodModel)] : this.models;
    let last: LLMError | undefined;
    if (!/^[\x21-\x7E]+$/.test(this.apiKey)) throw new LLMError(401, 'llm_auth', this.apiKey ? 'GROQ_API_KEY contains invalid characters (spaces, quotes or non-English letters)' : 'GROQ_API_KEY is empty');
    for (const model of order) {
      const oss = model.startsWith('openai/gpt-oss');
      let r: Response;
      try {
        r = await this.fetcher(`${this.baseUrl.replace(/\/$/, '')}/chat/completions`, {
          method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.apiKey}` },
          // reasoning models spend part of max_tokens on hidden reasoning: keep it low and leave headroom
          body: JSON.stringify({ model, messages, ...body, max_tokens: maxTokens + (oss ? 700 : 0), ...(oss ? { reasoning_effort: 'low' } : {}) }),
        });
      } catch (e) {
        // a malformed header value (bad key characters) also makes fetch throw; do not mislabel it as a network problem
        if (/header|bytestring|invalid value/i.test(String((e as Error)?.message))) throw new LLMError(401, 'llm_auth', 'GROQ_API_KEY could not be sent (invalid characters)');
        throw new LLMError(0, 'llm_network', `Could not reach Groq (${(e as Error)?.name ?? 'error'}: ${String((e as Error)?.message ?? '').slice(0, 100)})`);
      }
      if (r.ok) { goodModel = model; return r; }
      const j: any = await r.json().catch(() => ({}));
      const code = String(j?.error?.code ?? ''); const msg = String(j?.error?.message ?? '').slice(0, 200);
      const kind = r.status === 401 || r.status === 403 ? 'llm_auth' : MODEL_GONE.has(code) || r.status === 404 ? 'llm_model' : r.status === 429 ? 'llm_rate' : 'llm_error';
      const err = new LLMError(r.status, kind, `Groq error ${r.status}${msg ? ': ' + msg : ''}`);
      if (kind === 'llm_model') { last = err; continue; } // try the next model
      throw err;
    }
    throw last ?? new LLMError(0, 'llm_model', 'No Groq model available');
  }
  async chat(messages: ChatMsg[], o: { json?: boolean; maxTokens?: number; temperature?: number } = {}) {
    const r = await this.call(messages, { temperature: o.temperature ?? 0.2, ...(o.json ? { response_format: { type: 'json_object' } } : {}) }, o.maxTokens ?? 1024);
    const j: any = await r.json();
    return stripThink(j.choices?.[0]?.message?.content ?? '');
  }
  stream(messages: ChatMsg[], o: { maxTokens?: number; temperature?: number } = {}): AsyncGenerator<string> {
    const self = this;
    async function* raw() {
      const r = await self.call(messages, { stream: true, temperature: o.temperature ?? 0.2 }, o.maxTokens ?? 1500);
      if (!r.body) throw new LLMError(0, 'llm_error', 'Empty response from Groq');
      const reader = r.body.getReader(); const dec = new TextDecoder(); let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i: number;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
          if (!line.startsWith('data:')) continue;
          const d = line.slice(5).trim();
          if (d === '[DONE]') return;
          try { const t = JSON.parse(d).choices?.[0]?.delta?.content; if (t) yield t as string; } catch { /* partial line */ }
        }
      }
    }
    return filterThink(raw());
  }
}
export function parseJsonLoose<T>(s: string): T | null {
  try { return JSON.parse(s.replace(/^```(?:json)?|```$/gm, '').trim()) as T; } catch { return null; }
}
