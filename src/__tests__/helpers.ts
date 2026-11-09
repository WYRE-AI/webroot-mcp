import { vi } from 'vitest';
import type { CallToolResult } from '../tools/types.js';
import type { WebrootCredentials } from '../types.js';

/**
 * Every fake credential used by the test suite lives here. .gitleaks.toml
 * allowlists these exact strings and nothing broader.
 */
export const FAKE_CREDS: WebrootCredentials = {
  clientId: 'client_test_id_not_real_0001',
  clientSecret: 'test-client-secret-not-real-0001',
  username: 'api-user@example.com',
  password: 'Test-Password-Not-Real-0001',
  gsmKey: 'AAAA-BBBB-CCCC-DDDD-EEEE',
};
export const FAKE_ENV_CREDS: WebrootCredentials = {
  clientId: 'env_client_id_must_not_be_used',
  clientSecret: 'env-client-secret-must-not-be-used-0000',
  username: 'env-user@example.com',
  password: 'Env-Password-Must-Not-Be-Used-0000',
  gsmKey: 'ENVK-ENVK-ENVK-ENVK-ENVK',
};
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';
export const FAKE_ACCESS_TOKEN = 'test-access-token-not-real-0001';
export const FAKE_REFRESH_TOKEN = 'test-refresh-token-not-real-0001';

export const ORIGIN = 'https://unityapi.webrootcloudav.com';
export const TOKEN_PATH = '/auth/token';
export const GSM = FAKE_CREDS.gsmKey;
export const BASIC = `Basic ${Buffer.from(`${FAKE_CREDS.clientId}:${FAKE_CREDS.clientSecret}`).toString('base64')}`;

/** Sets the five WEBROOT_* credential env vars (stdio / AUTH_MODE=env). */
export function setEnvCreds(c: WebrootCredentials = FAKE_CREDS): void {
  process.env.WEBROOT_CLIENT_ID = c.clientId;
  process.env.WEBROOT_CLIENT_SECRET = c.clientSecret;
  process.env.WEBROOT_USERNAME = c.username;
  process.env.WEBROOT_PASSWORD = c.password;
  process.env.WEBROOT_GSM_KEY = c.gsmKey;
}

export const CREDENTIAL_ENV_KEYS = ['WEBROOT_CLIENT_ID', 'WEBROOT_CLIENT_SECRET', 'WEBROOT_USERNAME', 'WEBROOT_PASSWORD', 'WEBROOT_GSM_KEY'];

export function clearEnvCreds(): void {
  for (const k of CREDENTIAL_ENV_KEYS) delete process.env[k];
}

/** The five X-Webroot-* gateway headers for a credential set. */
export function gatewayHeadersFor(c: WebrootCredentials = FAKE_CREDS): Record<string, string> {
  return {
    'x-webroot-client-id': c.clientId,
    'x-webroot-client-secret': c.clientSecret,
    'x-webroot-username': c.username,
    'x-webroot-password': c.password,
    'x-webroot-gsm-key': c.gsmKey,
  };
}

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

/** The error body shape the Unity API returns (observed live 2026-11-09), plus its x-wrrequestid header. */
export function vendorError(status: number, error: string, description: string, requestId = 'req-test-0001'): Response {
  return jsonResponse({ statusCode: status, requestId, error, error_description: description, AdditionalInformation: {} }, status, {
    'x-wrrequestid': requestId,
  });
}

export function tokenResponse(accessToken = FAKE_ACCESS_TOKEN, refreshToken = FAKE_REFRESH_TOKEN, expiresIn = 299): Response {
  return jsonResponse({ access_token: accessToken, token_type: 'bearer', expires_in: expiresIn, refresh_token: refreshToken, scope: '["Console.GSM"]' });
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string | undefined;
  redirect: RequestRedirect | undefined;
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

/** Answers POST /auth/token with a fresh bearer token (unless an earlier route handled it). */
export const tokenRoute: Route = (call) => (call.url.pathname === TOKEN_PATH ? tokenResponse() : undefined);

/**
 * Stubs globalThis.fetch as the Unity API. Routes run in order; the default
 * token route runs last so a test can override it. Unmatched requests answer
 * 599 so a wrong path fails loudly instead of looking like a vendor 404.
 */
export function mockWebroot(routes: Route[] = []) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const body = init?.body === undefined || init?.body === null ? undefined : String(init.body);
    const call: RecordedCall = { method: init?.method ?? 'GET', url, headers, body, redirect: init?.redirect };
    calls.push(call);
    for (const route of [...routes, tokenRoute]) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  const apiCalls = () => calls.filter((c) => c.url.pathname !== TOKEN_PATH);
  const tokenCalls = () => calls.filter((c) => c.url.pathname === TOKEN_PATH);
  return { calls, apiCalls, tokenCalls, fetchMock };
}

/** Answers every API (non-token) request with the given response factory. */
export function api(respond: (call: RecordedCall) => Response): Route {
  return (call) => (call.url.pathname === TOKEN_PATH ? undefined : respond(call));
}
