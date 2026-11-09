import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials, runWithCredentials } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { createServer } from '../server.js';
import { SCOPES } from '../token.js';
import { getDefaultToolset } from '../tools/index.js';
import { logger } from '../utils/logger.js';
import { VERSION } from '../version.js';
import {
  api,
  BASIC,
  clearEnvCreds,
  FAKE_ACCESS_TOKEN,
  FAKE_CREDS,
  FAKE_ENV_CREDS,
  FAKE_REFRESH_TOKEN,
  GSM,
  jsonResponse,
  mockWebroot,
  ORIGIN,
  setEnvCreds,
  textOf,
  TOKEN_PATH,
  tokenResponse,
  vendorError,
} from './helpers.js';

const CONSOLE = 'webroot_console_get';
const SITES = 'webroot_sites_list';

let logSpy: ReturnType<typeof vi.spyOn>;
const logged = () => logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');

beforeEach(() => {
  setEnvCreds();
  process.env.LOG_LEVEL = 'debug';
  logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  logSpy.mockRestore();
  resetGatewayLock();
  clearEnvCreds();
  delete process.env.AUTH_MODE;
  process.env.LOG_LEVEL = 'error';
});

describe('token request (OAuth2 password grant)', () => {
  it('POSTs exactly the documented headers and form body to /auth/token with redirect: manual', async () => {
    const { tokenCalls } = mockWebroot([api(() => jsonResponse({ GSMConsoleName: 'Contoso MSP' }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(tokenCalls()).toHaveLength(1);
    const call = tokenCalls()[0];
    expect(call.method).toBe('POST');
    expect(call.url.href).toBe(`${ORIGIN}${TOKEN_PATH}`);
    expect(call.redirect).toBe('manual');
    expect(call.headers).toEqual({
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
      authorization: BASIC,
      'user-agent': `webroot-mcp/${VERSION}`,
    });
    expect(Object.fromEntries(new URLSearchParams(call.body))).toEqual({
      grant_type: 'password',
      username: FAKE_CREDS.username,
      password: FAKE_CREDS.password,
      scope: SCOPES,
    });
  });

  it('requests only the four read scopes, never "*" or write scopes', () => {
    expect(SCOPES).toBe('Console.GSM SkyStatus.GSM SkyStatus.Site SkyStatus.Reporting');
    expect(SCOPES).not.toMatch(/\*|ECom|Notifications|SecureCloud|Console\.Access/);
  });
});

describe('API request', () => {
  it('sends exactly Authorization: Bearer, accept and user-agent to the fixed /service origin with redirect: manual', async () => {
    const { apiCalls } = mockWebroot([api(() => jsonResponse({ GSMConsoleName: 'Contoso MSP' }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()).toHaveLength(1);
    const call = apiCalls()[0];
    expect(call.method).toBe('GET');
    expect(call.url.href).toBe(`${ORIGIN}/service/api/console/gsm/${GSM}`);
    expect(call.headers).toEqual({ authorization: `Bearer ${FAKE_ACCESS_TOKEN}`, accept: 'application/json', 'user-agent': `webroot-mcp/${VERSION}` });
    expect(call.redirect).toBe('manual');
    expect(call.body).toBeUndefined();
  });

  it('the health ping is unauthenticated: no token request and no Authorization header', async () => {
    const { calls } = mockWebroot([api(() => jsonResponse(''))]);
    const res = await getDefaultToolset().dispatch('webroot_health_ping', {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(calls[0].url.href).toBe(`${ORIGIN}/service/api/health/ping`);
    expect(calls[0].headers.authorization).toBeUndefined();
  });

  it('reports the package version in user-agent', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('token lifecycle', () => {
  it('reuses a live token across calls', async () => {
    const { tokenCalls, apiCalls } = mockWebroot([api(() => jsonResponse({}))]);
    await getDefaultToolset().dispatch(CONSOLE, {});
    await getDefaultToolset().dispatch(SITES, {});
    expect(tokenCalls()).toHaveLength(1);
    expect(apiCalls()).toHaveLength(2);
  });

  it('refreshes an expiring token with the rotating refresh token and Basic client auth', async () => {
    let n = 0;
    const { tokenCalls } = mockWebroot([
      (call) => (call.url.pathname === TOKEN_PATH ? tokenResponse(`access-${++n}`, `refresh-${n}`, 1) : undefined),
      api(() => jsonResponse({})),
    ]);
    const ts = getDefaultToolset();
    await ts.dispatch(CONSOLE, {});
    await ts.dispatch(CONSOLE, {});
    await ts.dispatch(CONSOLE, {});
    const bodies = tokenCalls().map((c) => Object.fromEntries(new URLSearchParams(c.body)));
    expect(bodies[0].grant_type).toBe('password');
    expect(bodies[1]).toEqual({ grant_type: 'refresh_token', refresh_token: 'refresh-1', scope: SCOPES });
    expect(bodies[2]).toEqual({ grant_type: 'refresh_token', refresh_token: 'refresh-2', scope: SCOPES });
    expect(tokenCalls().every((c) => c.headers.authorization === BASIC)).toBe(true);
  });

  it('falls back to the password grant when the refresh token is rejected (400 invalid_grant)', async () => {
    let n = 0;
    const { tokenCalls, apiCalls } = mockWebroot([
      (call) => {
        if (call.url.pathname !== TOKEN_PATH) return undefined;
        const grant = new URLSearchParams(call.body).get('grant_type');
        if (grant === 'refresh_token') return vendorError(400, 'invalid_grant', 'refresh token expired');
        return tokenResponse(`access-${++n}`, `refresh-${n}`, 1);
      },
      api(() => jsonResponse({})),
    ]);
    const ts = getDefaultToolset();
    await ts.dispatch(CONSOLE, {});
    const res = await ts.dispatch(CONSOLE, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(tokenCalls().map((c) => new URLSearchParams(c.body).get('grant_type'))).toEqual(['password', 'refresh_token', 'password']);
    expect(apiCalls()[1].headers.authorization).toBe('Bearer access-2');
  });

  it('on 401 invalid_token it gets a new token and retries exactly once', async () => {
    let n = 0;
    let first = true;
    const { apiCalls, tokenCalls } = mockWebroot([
      (call) => (call.url.pathname === TOKEN_PATH ? tokenResponse(`access-${++n}`, `refresh-${n}`) : undefined),
      api(() => {
        if (first) {
          first = false;
          return vendorError(401, 'invalid_token', 'Access was denied due to invalid token.');
        }
        return jsonResponse({ GSMConsoleName: 'ok' });
      }),
    ]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls().map((c) => c.headers.authorization)).toEqual(['Bearer access-1', 'Bearer access-2']);
    expect(tokenCalls()).toHaveLength(2);
  });

  it('a second 401 is reported, not retried again', async () => {
    const { apiCalls } = mockWebroot([api(() => vendorError(401, 'invalid_token', 'Access was denied due to invalid token.', 'req-401'))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 401/);
    expect(apiCalls()).toHaveLength(2);
  });

  it('concurrent calls with the same credentials share one token request', async () => {
    const { tokenCalls, apiCalls } = mockWebroot([api(() => jsonResponse({}))]);
    const ts = getDefaultToolset();
    await Promise.all(Array.from({ length: 8 }, () => ts.dispatch(CONSOLE, {})));
    expect(tokenCalls()).toHaveLength(1);
    expect(apiCalls()).toHaveLength(8);
  });

  it('different credentials never share a token', async () => {
    const other = { ...FAKE_CREDS, username: 'other-user@example.com' };
    const { tokenCalls, apiCalls } = mockWebroot([
      (call) => (call.url.pathname === TOKEN_PATH ? tokenResponse(`tok-for-${new URLSearchParams(call.body).get('username')}`) : undefined),
      api(() => jsonResponse({})),
    ]);
    lockGatewayMode();
    await runWithCredentials(FAKE_CREDS, () => getDefaultToolset().dispatch(CONSOLE, {}));
    await runWithCredentials(other, () => getDefaultToolset().dispatch(CONSOLE, {}));
    expect(tokenCalls()).toHaveLength(2);
    expect(apiCalls().map((c) => c.headers.authorization)).toEqual([`Bearer tok-for-${FAKE_CREDS.username}`, 'Bearer tok-for-other-user@example.com']);
  });

  it('a token endpoint error surfaces the vendor error and request id, never the credentials', async () => {
    const { apiCalls } = mockWebroot([
      (call) => (call.url.pathname === TOKEN_PATH ? vendorError(400, 'invalid_client', 'client_id has not been sent.', 'req-tok-1') : undefined),
    ]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(/token/i);
    expect(text).toMatch(/HTTP 400 invalid_client/);
    expect(text).toContain('client_id has not been sent.');
    expect(text).toContain('request_id: req-tok-1');
    for (const v of [FAKE_CREDS.clientSecret, FAKE_CREDS.password]) expect(text).not.toContain(v);
    expect(apiCalls()).toHaveLength(0);
  });

  it('a token response without an access_token is an error', async () => {
    mockWebroot([(call) => (call.url.pathname === TOKEN_PATH ? jsonResponse({ token_type: 'bearer' }) : undefined)]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/access_token/);
  });
});

describe('credential validation (before any network call)', () => {
  it.each([
    ['WEBROOT_CLIENT_ID', 'has:colon'],
    ['WEBROOT_CLIENT_ID', 'bad\r\nX-Injected: 1'],
    ['WEBROOT_CLIENT_SECRET', 'bad\nsecret'],
    ['WEBROOT_USERNAME', 'user name@example.com'],
    // process.env cannot hold NUL, so use another control character.
    ['WEBROOT_PASSWORD', 'bad\u0007password'],
    ['WEBROOT_GSM_KEY', '../../admins'],
    ['WEBROOT_GSM_KEY', 'AAAA/BBBB'],
    ['WEBROOT_GSM_KEY', 'AAAA%2FBBBB'],
  ])('rejects %s=%j', async (key, value) => {
    process.env[key] = value;
    const { calls } = mockWebroot([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('X-Injected');
    expect(calls).toHaveLength(0);
  });

  it('reports every missing env var by name in stdio mode', async () => {
    delete process.env.WEBROOT_PASSWORD;
    delete process.env.WEBROOT_GSM_KEY;
    const { calls } = mockWebroot();
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/WEBROOT_PASSWORD/);
    expect(textOf(res)).toMatch(/WEBROOT_GSM_KEY/);
    expect(calls).toHaveLength(0);
  });
});

describe('redirects', () => {
  it.each([301, 302, 303, 307, 308])('refuses API HTTP %i and never follows Location', async (status) => {
    const { apiCalls } = mockWebroot([api(() => new Response(null, { status, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(new RegExp(`redirect.*HTTP ${status}`, 'i'));
    expect(apiCalls()).toHaveLength(1);
    expect(apiCalls()[0].url.hostname).toBe('unityapi.webrootcloudav.com');
  });

  it('refuses a redirect from the token endpoint (credentials are never re-sent)', async () => {
    const { calls } = mockWebroot([
      (call) => (call.url.pathname === TOKEN_PATH ? new Response(null, { status: 302, headers: { location: 'https://evil.example.net/' } }) : undefined),
    ]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/redirect.*HTTP 302/i);
    expect(calls).toHaveLength(1);
  });
});

describe('error mapping', () => {
  it.each([
    [403, 'insufficient_scope', /HTTP 403/, /scope|permission/i],
    [404, 'not_found', /HTTP 404/, /not found/i],
    [429, 'too_many_requests', /HTTP 429/, /rate/i],
    [500, 'server_error', /HTTP 500/, /Upstream says/],
    [503, 'unavailable', /HTTP 503/, /Upstream says/],
  ])('HTTP %i surfaces status, vendor error, description and request id', async (status, error, statusRe, hintRe) => {
    mockWebroot([api(() => vendorError(status, error, `Upstream says ${error}`, `req-${status}-abc`))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(statusRe);
    expect(text).toContain(error);
    expect(text).toMatch(hintRe);
    expect(text).toContain(`Upstream says ${error}`);
    expect(text).toContain(`request_id: req-${status}-abc`);
  });

  it('accepts the documented capitalised {"Error": ...} body too', async () => {
    mockWebroot([api(() => jsonResponse({ Error: 'insufficient_scope' }, 403, { 'x-wrrequestid': 'req-cap-1' }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(textOf(res)).toMatch(/HTTP 403 insufficient_scope/);
    expect(textOf(res)).toContain('request_id: req-cap-1');
  });

  it('includes Retry-After on 429', async () => {
    mockWebroot([api(() => jsonResponse({ error: 'too_many_requests' }, 429, { 'retry-after': '17' }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(textOf(res)).toMatch(/Retry after 17s/);
  });

  it('takes the request id from the x-wrrequestid header when the body is not JSON', async () => {
    mockWebroot([api(() => new Response('<html>Bad gateway</html>', { status: 502, headers: { 'x-wrrequestid': 'req-hdr-1' } }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 502/);
    expect(textOf(res)).toContain('request_id: req-hdr-1');
  });

  it('maps a network failure to a clear error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/could not reach/i);
  });
});

describe('credentials never leak', () => {
  const SECRETS = [FAKE_CREDS.clientSecret, FAKE_CREDS.password, FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN];

  it('are redacted when the vendor echoes them in an error, and absent from logs', async () => {
    mockWebroot([api(() => vendorError(500, 'server_error', `boom ${SECRETS.join(' ')} Bearer ${FAKE_ACCESS_TOKEN}`))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    for (const s of SECRETS) {
      expect(textOf(res)).not.toContain(s);
      expect(logged()).not.toContain(s);
    }
    expect(textOf(res)).toContain('[REDACTED]');
  });

  it('a token-endpoint error echoing the password is redacted', async () => {
    mockWebroot([(call) => (call.url.pathname === TOKEN_PATH ? vendorError(400, 'invalid_grant', `bad password ${FAKE_CREDS.password}`) : undefined)]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(textOf(res)).not.toContain(FAKE_CREDS.password);
    expect(logged()).not.toContain(FAKE_CREDS.password);
  });

  it('are redacted from successful output that happens to contain them', async () => {
    mockWebroot([api(() => jsonResponse({ note: `secret=${FAKE_CREDS.clientSecret} token=${FAKE_ACCESS_TOKEN}` }))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(textOf(res)).not.toContain(FAKE_CREDS.clientSecret);
    expect(textOf(res)).not.toContain(FAKE_ACCESS_TOKEN);
  });

  it('gateway (header) credentials are redacted from errors and logs too', async () => {
    lockGatewayMode();
    clearEnvCreds();
    const gw = { ...FAKE_CREDS, clientSecret: 'gw-secret-xyz-9', password: 'gw-pass-xyz-9' };
    mockWebroot([api(() => vendorError(500, 'server_error', `boom ${gw.clientSecret} ${gw.password}`))]);
    const res = await runWithCredentials(gw, () => getDefaultToolset().dispatch(CONSOLE, {}));
    for (const s of [gw.clientSecret, gw.password]) {
      expect(textOf(res)).not.toContain(s);
      expect(logged()).not.toContain(s);
    }
  });

  it('the logger redacts the per-request credentials in scope', () => {
    lockGatewayMode();
    clearEnvCreds();
    runWithCredentials(FAKE_CREDS, () => {
      logger.warn(`message with ${FAKE_CREDS.clientSecret}`, { echoed: FAKE_CREDS.password, id: FAKE_CREDS.clientId });
    });
    expect(logSpy).toHaveBeenCalled();
    for (const s of [FAKE_CREDS.clientSecret, FAKE_CREDS.password, FAKE_CREDS.clientId]) expect(logged()).not.toContain(s);
    expect(logged()).toContain('[REDACTED]');
  });

  it('an unexpected internal error never echoes raw error text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error(`socket closed for ${FAKE_CREDS.password}`); }));
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_CREDS.password);
    expect(logged()).not.toContain(FAKE_CREDS.password);
  });

  it('nothing logged during a full successful call contains a secret', async () => {
    mockWebroot([api(() => jsonResponse({ GSMConsoleName: 'x' }))]);
    await getDefaultToolset().dispatch(CONSOLE, {});
    expect(logSpy).toHaveBeenCalled();
    for (const s of SECRETS) expect(logged()).not.toContain(s);
  });
});

describe('credential source', () => {
  it('stdio/env mode reads the five WEBROOT_* variables', () => {
    expect(resolveCredentials()).toEqual(FAKE_CREDS);
  });

  it('gateway mode never falls back to the environment', async () => {
    setEnvCreds(FAKE_ENV_CREDS);
    process.env.AUTH_MODE = 'gateway';
    expect(() => resolveCredentials()).toThrow(/X-Webroot-/);
    const { calls } = mockWebroot([api(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(CONSOLE, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('gateway mode uses the per-request credentials, not env', async () => {
    setEnvCreds(FAKE_ENV_CREDS);
    lockGatewayMode();
    const { tokenCalls, apiCalls } = mockWebroot([api(() => jsonResponse({}))]);
    const res = await runWithCredentials(FAKE_CREDS, () => getDefaultToolset().dispatch(CONSOLE, {}));
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(tokenCalls()[0].headers.authorization).toBe(BASIC);
    expect(new URLSearchParams(tokenCalls()[0].body).get('username')).toBe(FAKE_CREDS.username);
    expect(apiCalls()[0].url.pathname).toBe(`/service/api/console/gsm/${FAKE_CREDS.gsmKey}`);
  });
});

describe('end to end over MCP (mocked upstream)', () => {
  it('tools/list returns 25 read-only tools and tools/call round-trips a read', async () => {
    const { apiCalls } = mockWebroot([
      (call) =>
        call.url.pathname === `/service/api/console/gsm/${GSM}/sites/site-1/endpoints`
          ? jsonResponse({
              TotalAvailable: 120,
              PageNr: 2,
              PageSize: 50,
              Endpoints: [{ EndpointId: 'ep-1', HostName: 'PC-01', InfectedNow: false }],
            })
          : undefined,
    ]);
    const server = createServer(getDefaultToolset());
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'e2e', version: '0.0.0' });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(25);
      expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);

      const result = (await client.callTool({ name: 'webroot_endpoints_list', arguments: { siteId: 'site-1', type: 'active', pageSize: 50, pageNr: 2 } })) as {
        isError?: boolean;
        content: Array<{ type: string; text: string }>;
      };
      expect(result.isError, result.content[0].text).toBeFalsy();
      const body = JSON.parse(result.content[0].text);
      expect(body).toMatchObject({ TotalAvailable: 120, PageNr: 2, PageSize: 50 });
      expect(body.Endpoints[0]).toMatchObject({ EndpointId: 'ep-1', HostName: 'PC-01' });
      expect(apiCalls()).toHaveLength(1);
      expect(apiCalls()[0].url.search).toBe('?type=active&pageSize=50&pageNr=2');
    } finally {
      await client.close();
      await server.close();
    }
  });
});
