import { hmac, hex, timingSafeEqual, b64u, unb64u } from './crypto';
import type { Env } from './types';

export interface EitaaUser { id: number; first_name?: string; last_name?: string; username?: string }

/** Validates Eitaa Web App launch data (Telegram-compatible scheme: HMAC-SHA256 keyed with "WebAppData"+bot token). */
export async function verifyEitaaInitData(initData: string, botToken: string | undefined, maxAgeSec = 86400, nowSec = Date.now() / 1000): Promise<EitaaUser | null> {
  if (!initData || initData.length > 4096 || !botToken) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');
  const check = [...params.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('\n');
  // Tokens may be shown as "bot<id>:<secret>" (URL form) or bare "<id>:<secret>"; try both forms.
  let ok = false;
  const bare = botToken.trim().replace(/^bot/i, '');
  for (const tok of new Set([bare, 'bot' + bare])) {
    const computed = hex(await hmac(await hmac('WebAppData', tok), check));
    if (timingSafeEqual(computed, hash.toLowerCase())) ok = true;
  }
  if (!ok) return null;
  const authDate = Number(params.get('auth_date'));
  if (!authDate || nowSec - authDate > maxAgeSec || authDate - nowSec > 300) return null;
  try {
    const u = JSON.parse(params.get('user') ?? '');
    return typeof u?.id === 'number' ? (u as EitaaUser) : null;
  } catch { return null; }
}

export interface GoogleUser { sub: string; name: string }
/** Verifies a Google Sign-In ID token through Google's tokeninfo endpoint and checks audience, issuer, expiry and email verification. */
export async function verifyGoogleIdToken(credential: string, clientId: string, nowSec = Date.now() / 1000, fetcher: typeof fetch = fetch): Promise<GoogleUser | null> {
  if (!credential || credential.length > 4096 || !clientId) return null;
  try {
    const r = await fetcher(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`);
    if (!r.ok) return null;
    const j: any = await r.json();
    const okIss = j.iss === 'accounts.google.com' || j.iss === 'https://accounts.google.com';
    if (j.aud !== clientId || !okIss || !j.sub || Number(j.exp) <= nowSec || String(j.email_verified) !== 'true') return null;
    return { sub: String(j.sub), name: String(j.given_name ?? j.name ?? '').slice(0, 60) };
  } catch { return null; }
}

export async function signSession(userId: string, secret: string, ttlSec = 7 * 86400, nowSec = Date.now() / 1000) {
  const payload = b64u(JSON.stringify({ u: userId, e: Math.floor(nowSec + ttlSec) }));
  return `${payload}.${hex(await hmac(secret, payload))}`;
}
export async function verifySession(token: string | null, secret: string, nowSec = Date.now() / 1000): Promise<string | null> {
  if (!token || !secret) return null;
  const [payload, sig] = token.split('.');
  if (!payload || !sig || !timingSafeEqual(hex(await hmac(secret, payload)), sig)) return null;
  try {
    const { u, e } = JSON.parse(unb64u(payload));
    return typeof u === 'string' && e > nowSec ? u : null;
  } catch { return null; }
}
export const bearer = (req: Request) => (req.headers.get('Authorization') ?? '').replace(/^Bearer /, '') || null;

export async function authenticate(req: Request, env: Env) { return verifySession(bearer(req), env.SESSION_SECRET ?? ''); }
