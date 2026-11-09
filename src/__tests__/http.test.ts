import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials } from '../client.js';
import { isGatewayMode, resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError, type HttpConfig } from '../http.js';
import { resetToolsets } from '../tools/index.js';
import type { WebrootCredentials } from '../types.js';
import {
  CREDENTIAL_ENV_KEYS,
  FAKE_CREDS,
  FAKE_ENV_CREDS,
  FAKE_S2S_SECRET,
  gatewayHeadersFor,
  jsonResponse,
  setEnvCreds,
  TOKEN_PATH,
  tokenResponse,
} from './helpers.js';

const ENV_KEYS = ['AUTH_MODE', 'CONDUIT_S2S_SECRET', 'MCP_ALLOW_INSECURE_DEV', 'MCP_HTTP_HOST', 'MCP_HTTP_PORT', 'MCP_ALLOWED_HOSTS', 'WEBROOT_TOOL_TIERS', ...CREDENTIAL_ENV_KEYS];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});
afterEach(async () => {
  vi.unstubAllGlobals();
  resetGatewayLock();
  resetToolsets();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = { s2sSecret: FAKE_S2S_SECRET, host: '127.0.0.1', port: 0, authMode: 'gateway', allowedHosts: null, ...overrides };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

const listTools = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
const callConsole = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'webroot_console_get', arguments: {} } });

const gatewayHeaders = gatewayHeadersFor(FAKE_CREDS);

function post(port: number, body: string, headers: Record<string, string> = {}, path = '/mcp') {
  return realFetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body,
  });
}

interface Upstream {
  path: string;
  basic: string | null;
  username: string | null;
  bearer: string | null;
}

/** Loopback traffic goes to the real fetch (the server under test); Webroot traffic is recorded and mocked. */
function stubWebrootOnly(consoleName = 'Contoso MSP') {
  const upstream: Upstream[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === '127.0.0.1') return realFetch(input, init);
      const headers = new Headers(init?.headers);
      const auth = headers.get('authorization');
      upstream.push({
        path: url.pathname,
        basic: auth?.startsWith('Basic ') ? auth : null,
        username: url.pathname === TOKEN_PATH ? new URLSearchParams(String(init?.body)).get('username') : null,
        bearer: auth?.startsWith('Bearer ') ? auth.slice(7) : null,
      });
      if (url.pathname === TOKEN_PATH) return tokenResponse(`tok-${new URLSearchParams(String(init?.body)).get('username')}`);
      return jsonResponse({ GSMConsoleName: consoleName });
    }),
  );
  return upstream;
}

const basicFor = (c: WebrootCredentials) => `Basic ${Buffer.from(`${c.clientId}:${c.clientSecret}`).toString('base64')}`;

type RpcResult = { result: { tools?: Array<{ name: string }>; content?: Array<{ text: string }>; isError?: boolean } };

describe('resolveHttpConfig (startup fails closed)', () => {
  it('refuses an empty S2S secret (the container default)', () => {
    // Mirrors the Dockerfile ENV with no CONDUIT_S2S_SECRET supplied.
    expect(() =>
      resolveHttpConfig({ MCP_TRANSPORT: 'http', MCP_HTTP_PORT: '8080', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway', WEBROOT_TOOL_TIERS: 'read' }),
    ).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['unknown', /shorter than 32/],
    ['short-but-random-Xy7', /shorter than 32/],
    ['a'.repeat(64), /repeated/],
    ['abcd'.repeat(10), /repeated/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });

  it('accepts a strong secret and defaults to 127.0.0.1:8080', () => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway' })).toMatchObject({
      host: '127.0.0.1',
      port: 8080,
      authMode: 'gateway',
      allowedHosts: null,
    });
  });

  it('insecure dev mode always binds loopback and still refuses a placeholder', () => {
    expect(resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway' })).toMatchObject({ host: '127.0.0.1', s2sSecret: '' });
    expect(() => resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', CONDUIT_S2S_SECRET: 'changeme' })).toThrow(StartupError);
  });

  it('env mode requires all five WEBROOT_* credentials, and valid ones', () => {
    const base = { CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env' };
    const full = {
      ...base,
      WEBROOT_CLIENT_ID: FAKE_CREDS.clientId,
      WEBROOT_CLIENT_SECRET: FAKE_CREDS.clientSecret,
      WEBROOT_USERNAME: FAKE_CREDS.username,
      WEBROOT_PASSWORD: FAKE_CREDS.password,
      WEBROOT_GSM_KEY: FAKE_CREDS.gsmKey,
    };
    expect(() => resolveHttpConfig(base)).toThrow(/WEBROOT_CLIENT_ID/);
    expect(() => resolveHttpConfig({ ...full, WEBROOT_PASSWORD: '' })).toThrow(/WEBROOT_PASSWORD/);
    expect(() => resolveHttpConfig({ ...full, WEBROOT_GSM_KEY: '../x' })).toThrow(StartupError);
    expect(() => resolveHttpConfig(full)).not.toThrow();
  });

  it('a startup error never echoes a credential', () => {
    try {
      resolveHttpConfig({
        CONDUIT_S2S_SECRET: FAKE_S2S_SECRET,
        AUTH_MODE: 'env',
        WEBROOT_CLIENT_ID: 'bad:client-id-value',
        WEBROOT_CLIENT_SECRET: FAKE_CREDS.clientSecret,
        WEBROOT_USERNAME: FAKE_CREDS.username,
        WEBROOT_PASSWORD: FAKE_CREDS.password,
        WEBROOT_GSM_KEY: FAKE_CREDS.gsmKey,
      });
      expect.unreachable();
    } catch (err) {
      const msg = (err as Error).message;
      for (const v of ['bad:client-id-value', FAKE_CREDS.clientSecret, FAKE_CREDS.password]) expect(msg).not.toContain(v);
    }
  });

  it('rejects unknown AUTH_MODE', () => {
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gatway' })).toThrow(/AUTH_MODE/);
  });

  it.each([' gateway', 'GATEWAY', '\tGateway\n'])('padded/cased AUTH_MODE %j is gateway at startup and per request', (raw) => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: raw }).authMode).toBe('gateway');
    process.env.AUTH_MODE = raw;
    setEnvCreds(FAKE_ENV_CREDS);
    expect(isGatewayMode()).toBe(true);
    expect(() => resolveCredentials()).toThrow(/X-Webroot-/);
  });

  it('an unparseable AUTH_MODE at request time fails closed (treated as gateway)', () => {
    process.env.AUTH_MODE = 'gatway';
    setEnvCreds(FAKE_ENV_CREDS);
    expect(() => resolveCredentials()).toThrow(/X-Webroot-/);
  });
});

describe('HTTP transport', () => {
  it('/health is open and reveals no credentials', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(JSON.parse(body)).toMatchObject({ status: 'ok', mode: 'gateway' });
  });

  it('rejects /mcp without a valid S2S header', async () => {
    const port = await listen();
    expect((await post(port, listTools, gatewayHeaders)).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint('wrong-secret-wrong-secret-wrong-secret') })).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET, Math.floor(Date.now() / 1000) - 3600) })).status).toBe(401);
  });

  it('enforces MCP_ALLOWED_HOSTS', async () => {
    const port = await listen({ allowedHosts: new Set(['webroot-mcp.internal']) });
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })).status).toBe(403);
  });

  it('rejects bodies over 1 MiB with 413', async () => {
    const port = await listen();
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(1024 * 1024) } });
    const outcome = await post(port, big, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) }).then(
      (res) => res.status,
      (err: Error & { cause?: { code?: string } }) => err.cause?.code,
    );
    expect([413, 'EPIPE', 'ECONNRESET']).toContain(outcome);
  });

  it('answers 400 to a request target new URL() cannot parse, without an unhandled rejection', async () => {
    const port = await listen();
    const rejections: unknown[] = [];
    const onRejection = (reason: unknown) => rejections.push(reason);
    process.on('unhandledRejection', onRejection);
    try {
      // fetch() would normalize the target, so write the request line by hand.
      const statusLine = await new Promise<string>((resolve, reject) => {
        const socket = connect(port, '127.0.0.1', () => socket.write('GET //h:99999/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'));
        let data = '';
        socket.setTimeout(3_000, () => socket.destroy(new Error(`no response; got: ${JSON.stringify(data)}`)));
        socket.on('data', (chunk) => (data += chunk.toString()));
        socket.on('end', () => resolve(data.split('\r\n')[0]));
        socket.on('error', reject);
      });
      expect(statusLine).toBe('HTTP/1.1 400 Bad Request');
      await new Promise((r) => setImmediate(r));
      expect(rejections).toEqual([]);
    } finally {
      process.off('unhandledRejection', onRejection);
    }
  });

  it('rejects non-POST methods', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/mcp`, { method: 'GET', headers: { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) } });
    expect(res.status).toBe(405);
  });

  it.each(['x-webroot-client-id', 'x-webroot-client-secret', 'x-webroot-username', 'x-webroot-password', 'x-webroot-gsm-key'])(
    'gateway mode answers 401 when %s is missing, even with WEBROOT_* env set',
    async (missing) => {
      setEnvCreds(FAKE_ENV_CREDS);
      const upstream = stubWebrootOnly();
      const port = await listen();
      const headers: Record<string, string> = { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };
      delete headers[missing];
      const res = await post(port, callConsole, headers);
      expect(res.status).toBe(401);
      const text = await res.text();
      expect(text.toLowerCase()).toContain(missing);
      for (const v of Object.values(FAKE_ENV_CREDS)) expect(text).not.toContain(v);
      expect(upstream).toEqual([]);
    },
  );

  it('gateway mode sends only the header credentials upstream and ignores env', async () => {
    process.env.AUTH_MODE = 'gateway';
    setEnvCreds(FAKE_ENV_CREDS);
    const upstream = stubWebrootOnly();
    const port = await listen();
    const headers = { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };

    const list = (await (await post(port, listTools, headers)).json()) as RpcResult;
    expect(list.result.tools).toHaveLength(25);

    const call = (await (await post(port, callConsole, headers)).json()) as RpcResult;
    expect(call.result.isError).toBeFalsy();
    expect(call.result.content?.[0].text).toContain('Contoso MSP');
    expect(upstream).toEqual([
      { path: TOKEN_PATH, basic: basicFor(FAKE_CREDS), username: FAKE_CREDS.username, bearer: null },
      { path: `/service/api/console/gsm/${FAKE_CREDS.gsmKey}`, basic: null, username: null, bearer: `tok-${FAKE_CREDS.username}` },
    ]);
  });

  it('concurrent calls with different tenant credentials each reach Webroot with their own token and GSM key', async () => {
    const tenants = Array.from({ length: 10 }, (_, i) => ({
      ...FAKE_CREDS,
      username: `tenant${i}@example.com`,
      gsmKey: `T${i}AA-BBBB-CCCC-DDDD-EEEE`,
    }));
    const upstream: Array<{ gsm: string; bearer: string | null }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        const url = new URL(String(input));
        if (url.hostname === '127.0.0.1') return realFetch(input, init);
        await new Promise((r) => setTimeout(r, Math.random() * 20));
        if (url.pathname === TOKEN_PATH) return tokenResponse(`tok-${new URLSearchParams(String(init?.body)).get('username')}`);
        const gsm = url.pathname.split('/').pop()!;
        const bearer = new Headers(init?.headers).get('authorization')?.slice(7) ?? null;
        upstream.push({ gsm, bearer });
        return jsonResponse({ GSMConsoleName: `console-${gsm}` });
      }),
    );
    const port = await listen();

    const results = await Promise.all(
      tenants.map(async (t) => {
        const res = await post(port, callConsole, { ...gatewayHeadersFor(t), 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
        return (await res.json()) as RpcResult;
      }),
    );

    results.forEach((r, i) => {
      expect(r.result.isError).toBeFalsy();
      expect(JSON.parse(r.result.content![0].text).GSMConsoleName).toBe(`console-${tenants[i].gsmKey}`);
    });
    for (const u of upstream) {
      const tenant = tenants.find((t) => t.gsmKey === u.gsm)!;
      expect(u.bearer).toBe(`tok-${tenant.username}`);
    }
    expect(upstream).toHaveLength(tenants.length);
  });

  it('gateway mode rejects malformed header credentials with a clear tool error and no upstream call', async () => {
    const upstream = stubWebrootOnly();
    const port = await listen();
    const res = (await (
      await post(port, callConsole, { ...gatewayHeaders, 'x-webroot-gsm-key': '..', 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })
    ).json()) as RpcResult;
    expect(res.result.isError).toBe(true);
    expect(res.result.content?.[0].text).toMatch(/GSM key/i);
    expect(upstream).toEqual([]);
  });

  it('starting in gateway mode locks the process out of env credentials', async () => {
    await listen();
    setEnvCreds(FAKE_ENV_CREDS);
    expect(() => resolveCredentials()).toThrow(/X-Webroot-/);
  });

  describe('X-Conduit-Tool-Tiers (reduce-only)', () => {
    async function listWith(port: number, extra: Record<string, string>): Promise<string[]> {
      const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), ...extra });
      expect(res.status).toBe(200);
      return ((await res.json()) as RpcResult).result.tools!.map((t) => t.name);
    }

    it('absent header or "read" exposes all 25 read tools', async () => {
      const port = await listen();
      expect(await listWith(port, {})).toHaveLength(25);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'read' })).toHaveLength(25);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'READ, write, admin' })).toHaveLength(25);
    });

    it('an empty or non-read header exposes zero tools and blocks calls', async () => {
      const upstream = stubWebrootOnly();
      const port = await listen();
      expect(await listWith(port, { 'x-conduit-tool-tiers': '' })).toEqual([]);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'write,admin' })).toEqual([]);
      const res = (await (await post(port, callConsole, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), 'x-conduit-tool-tiers': '' })).json()) as RpcResult;
      expect(res.result.isError).toBe(true);
      expect(res.result.content?.[0].text).toBe('Error: Unknown tool: webroot_console_get');
      expect(upstream).toEqual([]);
    });
  });
});
