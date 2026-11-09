/**
 * OAuth 2.0 access tokens for the Unity API (Resource Owner Password
 * Credentials grant, per the Getting Started guide):
 * - POST /auth/token with HTTP Basic client auth and
 *   grant_type=password&username&password&scope;
 * - tokens live about 300 s; refresh with grant_type=refresh_token. Refresh
 *   tokens rotate, so concurrent refreshes for one credential are collapsed
 *   into a single request;
 * - a rejected refresh token (400 invalid_grant) falls back to the password
 *   grant.
 * Tokens live only in this process's memory, keyed by a SHA-256 of the
 * credential, and are never logged or returned to the model.
 */
import { createHash } from 'node:crypto';
import type { WebrootCredentials } from './types.js';
import { WebrootApiError } from './types.js';
import { sendJson, USER_AGENT, WEBROOT_ORIGIN } from './upstream.js';

export const TOKEN_URL = new URL('/auth/token', WEBROOT_ORIGIN);

/** The read scopes this server needs. Never "*", ECom.Shop, Notifications.*, SecureCloud.* or Console.Access. */
export const SCOPES = 'Console.GSM SkyStatus.GSM SkyStatus.Site SkyStatus.Reporting';

/** Refresh this long before the vendor expiry, so a token never dies mid-request. */
const EXPIRY_MARGIN_MS = 30_000;
const DEFAULT_EXPIRES_IN_S = 300;
const MAX_EXPIRES_IN_S = 3600;
/** Bound on distinct credentials cached at once (least recently used is dropped). */
const MAX_CACHED = 500;

interface CachedToken {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

const cache = new Map<string, CachedToken>();
const inflight = new Map<string, Promise<CachedToken>>();

function cacheKey(c: WebrootCredentials): string {
  return createHash('sha256').update(JSON.stringify([c.clientId, c.clientSecret, c.username, c.password])).digest('hex');
}

function remember(key: string, token: CachedToken): void {
  cache.delete(key);
  cache.set(key, token);
  if (cache.size > MAX_CACHED) cache.delete(cache.keys().next().value as string);
}

/** A valid access token for these credentials: cached, refreshed, or newly granted. */
export async function getAccessToken(creds: WebrootCredentials): Promise<string> {
  const key = cacheKey(creds);
  const cached = cache.get(key);
  if (cached && Date.now() < cached.expiresAt - EXPIRY_MARGIN_MS) return cached.accessToken;

  let pending = inflight.get(key);
  if (!pending) {
    pending = obtain(creds, cached?.refreshToken)
      .then((token) => {
        remember(key, token);
        return token;
      })
      .finally(() => inflight.delete(key));
    inflight.set(key, pending);
  }
  return (await pending).accessToken;
}

/** Marks `accessToken` as dead (after a 401) so the next getAccessToken refreshes. A newer token is left alone. */
export function invalidateAccessToken(creds: WebrootCredentials, accessToken: string): void {
  const cached = cache.get(cacheKey(creds));
  if (cached?.accessToken === accessToken) cached.expiresAt = 0;
}

/** Current token values for these credentials, so output and logs can redact them exactly. */
export function tokenSecrets(creds: WebrootCredentials): string[] {
  const cached = cache.get(cacheKey(creds));
  return cached ? [cached.accessToken, cached.refreshToken ?? ''].filter(Boolean) : [];
}

/** Test-only. */
export function resetTokenCache(): void {
  cache.clear();
  inflight.clear();
}

async function obtain(creds: WebrootCredentials, refreshToken: string | undefined): Promise<CachedToken> {
  if (refreshToken) {
    try {
      return await requestToken(creds, { grant_type: 'refresh_token', refresh_token: refreshToken });
    } catch (err) {
      // 400 invalid_grant (expired/rotated refresh token) or 401: start over with the password grant.
      if (!(err instanceof WebrootApiError && (err.status === 400 || err.status === 401))) throw err;
    }
  }
  return requestToken(creds, { grant_type: 'password', username: creds.username, password: creds.password });
}

async function requestToken(creds: WebrootCredentials, form: Record<string, string>): Promise<CachedToken> {
  const basic = Buffer.from(`${creds.clientId}:${creds.clientSecret}`).toString('base64');
  const body = await sendJson(
    TOKEN_URL,
    {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${basic}`,
        'user-agent': USER_AGENT,
      },
      body: new URLSearchParams({ ...form, scope: SCOPES }).toString(),
    },
    'POST /auth/token',
  );
  return parseToken(body);
}

function parseToken(body: unknown): CachedToken {
  const t = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const accessToken = typeof t.access_token === 'string' ? t.access_token.trim() : '';
  if (!/^[\x21-\x7e]+$/.test(accessToken)) throw new WebrootApiError('The Webroot token endpoint returned no usable access_token.');
  if (t.token_type !== undefined && String(t.token_type).toLowerCase() !== 'bearer') {
    throw new WebrootApiError('The Webroot token endpoint returned a token that is not a bearer token.');
  }
  const expiresIn = typeof t.expires_in === 'number' && t.expires_in > 0 ? Math.min(t.expires_in, MAX_EXPIRES_IN_S) : DEFAULT_EXPIRES_IN_S;
  const refreshToken = typeof t.refresh_token === 'string' && t.refresh_token.trim() ? t.refresh_token.trim() : undefined;
  return { accessToken, refreshToken, expiresAt: Date.now() + expiresIn * 1000 };
}
