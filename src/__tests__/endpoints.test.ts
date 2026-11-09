import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getDefaultToolset } from '../tools/index.js';
import { api, clearEnvCreds, GSM, jsonResponse, mockWebroot, setEnvCreds, textOf } from './helpers.js';

/**
 * One row per researched Unity API endpoint (OpenAPI 1.0.26287.1): the tool,
 * the arguments a model sends, and the exact upstream request. Paths are
 * relative to https://unityapi.webrootcloudav.com/service. Query pairs are
 * compared in order, decoded.
 */
type Row = { tool: string; args: Record<string, unknown>; path: string; query: Array<[string, string]> };

const T0 = '2026-10-01T00:00:00Z';
const T1 = '2026-10-08T00:00:00Z';
const C = `/api/console/gsm/${GSM}`;

const ROWS: Row[] = [
  { tool: 'webroot_health_ping', args: {}, path: '/api/health/ping', query: [] },
  { tool: 'webroot_console_get', args: {}, path: C, query: [] },
  { tool: 'webroot_sites_list', args: {}, path: `${C}/sites`, query: [] },
  { tool: 'webroot_sites_get', args: { siteId: 'site-1' }, path: `${C}/sites/site-1`, query: [] },
  { tool: 'webroot_sites_lookup', args: { siteKeycode: 'SITE-KEY1-0000-0000-0000' }, path: `${C}/lookupsite/SITE-KEY1-0000-0000-0000`, query: [] },
  { tool: 'webroot_statistics_console_get', args: {}, path: `${C}/statistics/endpointprotection`, query: [] },
  { tool: 'webroot_statistics_site_get', args: { siteId: 'site-1' }, path: `${C}/sites/site-1/statistics/endpointprotection`, query: [] },
  {
    tool: 'webroot_endpoints_list',
    args: { siteId: 'site-1', type: 'deactivated', hostName: 'PC-01', machineId: 'MID1', order: 'lastseen', orderDirection: 'D', pageSize: 100, pageNr: 2 },
    path: `${C}/sites/site-1/endpoints`,
    query: [['type', 'deactivated'], ['hostName', 'PC-01'], ['machineId', 'MID1'], ['order', 'lastseen'], ['orderDirection', 'D'], ['pageSize', '100'], ['pageNr', '2']],
  },
  { tool: 'webroot_endpoints_get', args: { siteId: 'site-1', endpointId: 'ep-1' }, path: `${C}/sites/site-1/endpoints/ep-1`, query: [] },
  { tool: 'webroot_groups_list', args: { siteId: 'site-1' }, path: `${C}/sites/site-1/groups`, query: [] },
  {
    tool: 'webroot_groups_list_endpoints',
    args: { siteId: 'site-1', groupId: 'grp-1', order: 'hostname', orderDirection: 'A', pageSize: 25, pageNr: 1 },
    path: `${C}/sites/site-1/groups/grp-1/endpoints`,
    query: [['order', 'hostname'], ['orderDirection', 'A'], ['pageSize', '25'], ['pageNr', '1']],
  },
  { tool: 'webroot_policies_list', args: {}, path: `${C}/policies`, query: [] },
  { tool: 'webroot_policies_list_site', args: { siteId: 'site-1' }, path: `${C}/sites/site-1/policies`, query: [] },
  {
    tool: 'webroot_threats_list_site',
    args: { siteId: 'site-1', startDate: T0, endDate: T1, returnedInfo: 'ExtendedInfo', pageSize: 50, pageNr: 3 },
    path: `${C}/sites/site-1/threathistory`,
    query: [['startDate', T0], ['endDate', T1], ['returnedInfo', 'ExtendedInfo'], ['pageSize', '50'], ['pageNr', '3']],
  },
  {
    tool: 'webroot_threats_list_endpoint',
    args: { siteId: 'site-1', endpointId: 'ep-1', startDate: T0, pageNr: 2 },
    path: `${C}/sites/site-1/endpoints/ep-1/threathistory`,
    query: [['startDate', T0], ['pageNr', '2']],
  },
  {
    tool: 'webroot_commands_list_site',
    args: {
      siteId: 'site-1',
      endpointId: 'ep-1',
      command: 'uninstall',
      commandState: '3',
      startDate: T0,
      endDate: T1,
      order: 'commandstate',
      orderDirection: 'A',
      pageSize: 10,
      pageNr: 4,
    },
    path: `${C}/sites/site-1/commands`,
    query: [
      ['endpointId', 'ep-1'],
      ['command', 'uninstall'],
      ['commandState', '3'],
      ['startDate', T0],
      ['endDate', T1],
      ['order', 'commandstate'],
      ['orderDirection', 'A'],
      ['pageSize', '10'],
      ['pageNr', '4'],
    ],
  },
  {
    tool: 'webroot_commands_list_endpoint',
    args: { siteId: 'site-1', endpointId: 'ep-1', command: 'scan', commandState: '6', order: 'daterequested', pageNr: 1 },
    path: `${C}/sites/site-1/endpoints/ep-1/commands`,
    query: [['command', 'scan'], ['commandState', '6'], ['order', 'daterequested'], ['pageNr', '1']],
  },
  { tool: 'webroot_admins_list', args: {}, path: `${C}/admins`, query: [] },
  { tool: 'webroot_admins_list_site', args: { siteId: 'site-1' }, path: `${C}/sites/site-1/admins`, query: [] },
  {
    tool: 'webroot_blockedurls_list',
    args: { siteId: 'site-1', includeDeactivated: true, includeHidden: false, pageNr: 2, pageSize: 200, startDate: T0, endDate: T1 },
    path: `${C}/sites/site-1/blockedurls/data`,
    query: [['includeDeactivated', 'true'], ['includeHidden', 'false'], ['pageNr', '2'], ['pageSize', '200'], ['startDate', T0], ['endDate', T1]],
  },
  { tool: 'webroot_dnsp_traffic_summary', args: { startDate: T0, endDate: T1 }, path: `${C}/dnsp/trafficsummary`, query: [['startDate', T0], ['endDate', T1]] },
  {
    tool: 'webroot_dnsp_blocked_list',
    args: { siteId: 'site-1', startDate: T0, endDate: T1, pageSize: 500, pageNr: 2 },
    path: `${C}/sites/site-1/dnsp/blockedtraffic`,
    query: [['startDate', T0], ['endDate', T1], ['pageSize', '500'], ['pageNr', '2']],
  },
  {
    tool: 'webroot_agent_status_gsm',
    args: { machineId: 'MID1', returnedInfo: ['BasicInfo', 'TimesAndStats'], modifiedSince: T0, batchSize: 500, continuation: 'cont-tok-1' },
    path: `/api/status/gsm/${GSM}`,
    query: [['machineId', 'MID1'], ['returnedInfo', 'BasicInfo,TimesAndStats'], ['modifiedSince', T0], ['batchSize', '500'], ['continuation', 'cont-tok-1']],
  },
  {
    tool: 'webroot_agent_status_site',
    args: { siteKeycode: 'SITE-KEY1-0000-0000-0000', returnedInfo: ['OSAndVersions'], batchSize: 1 },
    path: '/api/status/site/SITE-KEY1-0000-0000-0000',
    query: [['returnedInfo', 'OSAndVersions'], ['batchSize', '1']],
  },
  {
    tool: 'webroot_usage_sites_report',
    args: { reportType: 'ActiveEndpointsWithoutHidden', effectiveDate: T0 },
    path: `/api/status/reporting/gsm/${GSM}/sites`,
    query: [['reportType', 'ActiveEndpointsWithoutHidden'], ['effectiveDate', T0]],
  },
];

beforeEach(() => setEnvCreds());
afterEach(() => {
  vi.unstubAllGlobals();
  clearEnvCreds();
});

async function call(tool: string, args: Record<string, unknown>) {
  const mock = mockWebroot([api(() => jsonResponse({ ok: true }))]);
  const res = await getDefaultToolset().dispatch(tool, args);
  return { res, ...mock };
}

describe('every tool hits exactly its documented endpoint', () => {
  it('covers all 25 tools, one row each', () => {
    expect(ROWS.map((r) => r.tool).sort()).toEqual(getDefaultToolset().tools.map((t) => t.name).sort());
  });

  it.each(ROWS)('$tool', async ({ tool, args, path, query }) => {
    const { res, apiCalls } = await call(tool, args);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()).toHaveLength(1);
    const { url, method } = apiCalls()[0];
    expect(method).toBe('GET');
    expect(url.origin).toBe('https://unityapi.webrootcloudav.com');
    expect(url.pathname).toBe(`/service${path}`);
    expect([...url.searchParams.entries()]).toEqual(query);
  });
});

describe('the GSM key is bound to the credential, never to arguments', () => {
  it('a gsmKey/keyCode argument is dropped and cannot redirect a call to another console', async () => {
    const { res, apiCalls } = await call('webroot_sites_list', { gsmKey: 'OTHER-GSM0-0000-0000-0000', keyCode: 'OTHER' });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()[0].url.pathname).toBe(`/service/api/console/gsm/${GSM}/sites`);
  });

  it('no tool declares a gsmKey argument', () => {
    for (const t of getDefaultToolset().tools) expect(Object.keys(t.inputSchema.properties ?? {}), t.name).not.toContain('gsmKey');
  });
});

describe('path parameters', () => {
  it.each(['..', '.', '../admins', 'a/b', 'a\\b', '%2e%2e', 'x%2Fy', 'x%5cy', '', '   ', 'a\u0000b', 'a\nb', 'x'.repeat(257)])(
    'rejects siteId %j before any network call (including the token request)',
    async (bad) => {
      const { res, calls } = await call('webroot_endpoints_get', { siteId: bad, endpointId: 'ep-1' });
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/siteId/);
      expect(calls).toHaveLength(0);
    },
  );

  it('rejects a traversal in every path parameter of every tool', async () => {
    for (const tool of getDefaultToolset().tools) {
      const required = (tool.inputSchema.required ?? []) as string[];
      for (const key of required) {
        const args = Object.fromEntries(required.map((k) => [k, k === key ? '../x' : 'ok-1']));
        const { res, calls } = await call(tool.name, args);
        expect(res.isError, `${tool.name}.${key}`).toBe(true);
        expect(calls, `${tool.name}.${key}`).toHaveLength(0);
        vi.unstubAllGlobals();
      }
    }
  });

  it('percent-encodes reserved characters so they stay inside one segment', async () => {
    const { res, apiCalls } = await call('webroot_endpoints_get', { siteId: 'site 1?x=#', endpointId: 'ep:1@a' });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()[0].url.pathname).toBe(`/service/api/console/gsm/${GSM}/sites/site%201%3Fx%3D%23/endpoints/ep%3A1%40a`);
    expect(apiCalls()[0].url.search).toBe('');
  });
});

describe('array parameters', () => {
  // The Unity API has no bracket (name[]=) arrays; its only list parameter,
  // returnedInfo on the SkyStatus endpoints, is one comma-separated value.
  it('returnedInfo is sent as one comma-separated value, not repeated or bracketed', async () => {
    const { apiCalls } = await call('webroot_agent_status_site', { siteKeycode: 'K1', returnedInfo: ['BasicInfo', 'ExtendedInfo', 'Scheduling'] });
    expect(apiCalls()[0].url.search).toBe('?returnedInfo=BasicInfo%2CExtendedInfo%2CScheduling');
    expect(apiCalls()[0].url.searchParams.getAll('returnedInfo')).toEqual(['BasicInfo,ExtendedInfo,Scheduling']);
    expect([...apiCalls()[0].url.searchParams.keys()].some((k) => k.includes('['))).toBe(false);
  });

  it('rejects an unknown returnedInfo class', async () => {
    const { res, calls } = await call('webroot_agent_status_gsm', { returnedInfo: ['BasicInfo', 'Everything'] });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/returnedInfo\[1\].*BasicInfo/);
    expect(calls).toHaveLength(0);
  });

  it('an empty array is omitted', async () => {
    const { apiCalls } = await call('webroot_agent_status_gsm', { returnedInfo: [] });
    expect(apiCalls()[0].url.search).toBe('');
  });
});

describe('pagination is passed through, never auto-paged', () => {
  it('page-number pagination: one upstream call with the given pageNr; paging fields returned intact', async () => {
    const mock = mockWebroot([api(() => jsonResponse({ TotalAvailable: 500, PageNr: 3, PageSize: 50, Endpoints: [{ EndpointId: 'e' }] }))]);
    const res = await getDefaultToolset().dispatch('webroot_endpoints_list', { siteId: 's1', pageNr: 3 });
    expect(mock.apiCalls()).toHaveLength(1);
    expect(mock.apiCalls()[0].url.search).toBe('?pageNr=3');
    expect(JSON.parse(textOf(res))).toMatchObject({ TotalAvailable: 500, PageNr: 3, PageSize: 50 });
  });

  it('continuation-token pagination: the token is forwarded verbatim and ContinuationToken is returned', async () => {
    const token = 'eyJwYWdlIjoyfQ==+/abc';
    const mock = mockWebroot([api(() => jsonResponse({ QueryResults: [{ HostName: 'a' }], ContinuationToken: 'next-tok', ContinuationURI: 'x', Count: 1 }))]);
    const res = await getDefaultToolset().dispatch('webroot_agent_status_gsm', { continuation: token, batchSize: 1 });
    expect(mock.apiCalls()).toHaveLength(1);
    expect(mock.apiCalls()[0].url.searchParams.get('continuation')).toBe(token);
    expect(JSON.parse(textOf(res))).toMatchObject({ ContinuationToken: 'next-tok', Count: 1 });
  });

  it('MoreAvailable-style pages are not followed', async () => {
    const mock = mockWebroot([api(() => jsonResponse({ MoreAvailable: true, PageNr: 1, PageSize: 50, ThreatRecords: [] }))]);
    await getDefaultToolset().dispatch('webroot_threats_list_site', { siteId: 's1' });
    expect(mock.apiCalls()).toHaveLength(1);
  });
});

describe('limits are capped at the documented vendor maximum', () => {
  it.each([
    ['webroot_agent_status_gsm', {}, 'batchSize', 5000, '1000'],
    ['webroot_agent_status_site', { siteKeycode: 'K1' }, 'batchSize', 1001, '1000'],
    ['webroot_blockedurls_list', { siteId: 's1' }, 'pageSize', 5000, '1000'],
    ['webroot_dnsp_blocked_list', { siteId: 's1' }, 'pageSize', 50000, '10000'],
  ])('%s %s=%i is capped to %s', async (tool, base, key, value, expected) => {
    const { res, apiCalls } = await call(tool, { ...base, [key]: value });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(apiCalls()[0].url.searchParams.get(key)).toBe(expected);
  });

  it.each([
    ['webroot_agent_status_gsm', {}, 'batchSize', 0],
    ['webroot_blockedurls_list', { siteId: 's1' }, 'pageSize', 49],
    ['webroot_dnsp_blocked_list', { siteId: 's1' }, 'pageSize', 99],
    ['webroot_endpoints_list', { siteId: 's1' }, 'pageNr', 0],
    ['webroot_endpoints_list', { siteId: 's1' }, 'pageSize', 1.5],
  ])('%s rejects %s=%s below the documented minimum or non-integer', async (tool, base, key, value) => {
    const { res, calls } = await call(tool, { ...base, [key]: value });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain(key);
    expect(calls).toHaveLength(0);
  });
});

describe('enums and dates are validated before any call', () => {
  it.each([
    ['webroot_endpoints_list', { siteId: 's1', type: 'all' }, 'type'],
    ['webroot_endpoints_list', { siteId: 's1', order: 'name' }, 'order'],
    ['webroot_endpoints_list', { siteId: 's1', orderDirection: 'asc' }, 'orderDirection'],
    ['webroot_commands_list_site', { siteId: 's1', command: 'format' }, 'command'],
    ['webroot_commands_list_site', { siteId: 's1', commandState: '7' }, 'commandState'],
    ['webroot_commands_list_endpoint', { siteId: 's1', endpointId: 'e1', order: 'lastseen' }, 'order'],
    ['webroot_threats_list_site', { siteId: 's1', returnedInfo: 'BasicInfo' }, 'returnedInfo'],
    ['webroot_usage_sites_report', { reportType: 'Everything' }, 'reportType'],
    ['webroot_threats_list_site', { siteId: 's1', startDate: 'yesterday' }, 'startDate'],
    ['webroot_agent_status_gsm', { modifiedSince: '2026-13-45' }, 'modifiedSince'],
    ['webroot_blockedurls_list', { siteId: 's1', includeHidden: 'yes' }, 'includeHidden'],
  ])('%s rejects %j', async (tool, args, key) => {
    const { res, calls } = await call(tool, args);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toContain(key);
    expect(calls).toHaveLength(0);
  });

  it('enums are advertised in the input schema', () => {
    const tool = getDefaultToolset().tools.find((t) => t.name === 'webroot_endpoints_list')!;
    const props = tool.inputSchema.properties as Record<string, { enum?: string[] }>;
    expect(props.type.enum).toEqual(['active', 'deactivated']);
    expect(props.order.enum).toEqual(['hostname', 'firstseen', 'lastseen', 'agentversion', 'lastinfected']);
    expect(props.orderDirection.enum).toEqual(['A', 'D']);
  });
});
