/**
 * Credential scope and the authenticated GET used by every tool.
 * - Gateway mode: credentials come only from this request's X-Webroot-*
 *   headers (AsyncLocalStorage), never from the environment.
 * - The URL is built from an already-encoded path under /service and checked
 *   to stay on https://unityapi.webrootcloudav.com at exactly that path.
 * - A 401 gets one fresh token and one retry; nothing else is retried.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { validateCredentials } from './auth.js';
import { CREDENTIAL_ENV, CREDENTIAL_HEADERS, headerDisplayName, isGatewayMode } from './config.js';
import { getAccessToken, invalidateAccessToken, tokenSecrets } from './token.js';
import { ArgumentError, CredentialError, WebrootApiError, type WebrootCredentials } from './types.js';
import { sendJson, USER_AGENT, WEBROOT_ORIGIN } from './upstream.js';

export { runWithAbortSignal } from './upstream.js';

/** Every API path is served under this prefix (OpenAPI servers[0]). */
export const API_BASE_PATH = '/service';

const credentialStore = new AsyncLocalStorage<WebrootCredentials>();

/** Runs fn with per-request credentials (gateway mode: from the X-Webroot-* headers). */
export function runWithCredentials<T>(creds: WebrootCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** Values that must never appear in output or logs for these credentials (tokens included). */
export function credentialSecrets(creds: WebrootCredentials | undefined): string[] {
  if (!creds) return [];
  return [creds.clientId, creds.clientSecret, creds.password, ...tokenSecrets(creds)].map((s) => s.trim()).filter(Boolean);
}

/** Secrets of the per-request (gateway) credentials in scope, if any. Used by the logger. */
export function scopedSecrets(): string[] {
  return credentialSecrets(credentialStore.getStore());
}

const ALL_HEADERS = Object.values(CREDENTIAL_HEADERS).map(headerDisplayName).join(', ');

/**
 * Validated per-request credentials if in scope; otherwise the WEBROOT_* env
 * vars, except in gateway mode, which never reads env.
 */
export function resolveCredentials(): WebrootCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return validateCredentials(scoped);
  if (isGatewayMode()) {
    throw new CredentialError(`No Webroot credentials on this request. Gateway mode requires the ${ALL_HEADERS} headers.`);
  }
  const fromEnv = Object.fromEntries(
    Object.entries(CREDENTIAL_ENV).map(([field, name]) => [field, process.env[name]?.trim() ?? '']),
  ) as unknown as WebrootCredentials;
  const missing = (Object.keys(CREDENTIAL_ENV) as Array<keyof WebrootCredentials>).filter((f) => !fromEnv[f]).map((f) => CREDENTIAL_ENV[f]);
  if (missing.length) throw new CredentialError(`No Webroot credentials configured. Set ${missing.join(', ')}.`);
  return validateCredentials(fromEnv);
}

export type QueryValue = string | number | boolean;

export interface WebrootRequest {
  /** API path (e.g. /api/console/gsm/KEY/sites) with every dynamic segment already validated and percent-encoded. */
  path: string;
  /** Wire names as the vendor documents them, in send order. */
  query?: Record<string, QueryValue | undefined>;
  /** false only for the unauthenticated health ping. */
  auth?: boolean;
}

export function buildUrl(path: string, query: WebrootRequest['query'] = {}): URL {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) if (value !== undefined) params.append(key, String(value));
  const qs = params.toString();
  const fullPath = `${API_BASE_PATH}${path}`;
  const url = new URL(`${fullPath}${qs ? `?${qs}` : ''}`, WEBROOT_ORIGIN);
  if (url.origin !== WEBROOT_ORIGIN || url.pathname !== fullPath || !path.startsWith('/api/')) {
    throw new ArgumentError('Refusing to call a path outside the Webroot Unity API.');
  }
  return url;
}

export async function webrootGet(creds: WebrootCredentials | undefined, req: WebrootRequest): Promise<unknown> {
  const url = buildUrl(req.path, req.query);
  // The label is the API path; the GSM key is a tenant identifier, not a secret, and it helps support.
  const label = `GET ${req.path}`;
  const send = (accessToken?: string) =>
    sendJson(
      url,
      {
        method: 'GET',
        headers: {
          ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
          accept: 'application/json',
          'user-agent': USER_AGENT,
        },
      },
      label,
    );

  if (req.auth === false) return send();
  if (!creds) throw new CredentialError('No Webroot credentials for an authenticated call.');

  const token = await getAccessToken(creds);
  try {
    return await send(token);
  } catch (err) {
    if (!(err instanceof WebrootApiError && err.status === 401)) throw err;
    invalidateAccessToken(creds, token);
    return send(await getAccessToken(creds));
  }
}
