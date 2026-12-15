export interface Env {
  DB: D1Database;
  VEC?: VectorizeIndex; // optional: semantic search (without it, keyword search is used)
  AI?: Ai; // optional: embeddings for semantic search/cache
  R2?: R2Bucket; // optional: full-text snapshots of researched sources
  JOBS?: Queue<Job>; // optional: background jobs (without it, ingestion runs inline and auto-update is off)
  GROQ_API_KEY: string;
  EITAA_BOT_TOKEN?: string; // optional: only for auto-login inside Eitaa
  SESSION_SECRET?: string;
  GOOGLE_CLIENT_ID?: string; // public OAuth client id for "Continue with Google"
  TAVILY_API_KEY?: string; BRAVE_API_KEY?: string; GOOGLE_CSE_KEY?: string; GOOGLE_CSE_CX?: string; SEARXNG_URL?: string; // web-search engines (any one is enough)
  CURATED_SOURCES?: string; // 'true' adds the hand-picked scholarly/news sources
  GROQ_MODEL?: string;
  GROQ_BASE_URL?: string; // optional: proxy / Cloudflare AI Gateway URL for Groq
  ALLOW_GUEST?: string;
}
export type Mode = 'quick' | 'deep';
export interface Doc {
  url: string; title: string; text: string; provider: string;
  publishedAt?: number; // epoch seconds
}
export interface Understanding {
  language: string; topic: string; keywords: string[];
  needsFresh: boolean; queries: string[]; followsUp: boolean;
}
export interface SourceRef { url: string; title: string; provider: string; credibility: number; retrievedAt: number }
export type Job =
  | { type: 'ingest'; topic: string; docs: Doc[]; confidence: number; independentDomains: number; timeSensitive: boolean }
  | { type: 'revalidate'; itemId: number };
export type Emit = (event: string, data: unknown) => void;
