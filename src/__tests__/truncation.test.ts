import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderSafe } from '../redact.js';
import { getDefaultToolset } from '../tools/index.js';
import { api, clearEnvCreds, FAKE_CREDS, jsonResponse, mockWebroot, setEnvCreds, textOf } from './helpers.js';

const CAP = 2_000;

/** Unity API list pages: one array plus paging fields, which come after the array as the vendor sends them. */
function endpointsPage(n: number) {
  const Endpoints = Array.from({ length: n }, (_, i) => ({ EndpointId: `ep-${i}`, HostName: `PC-${i}`, LastSeen: '2026-10-01T00:00:00Z', InfectedNow: false }));
  return { Endpoints, TotalAvailable: 5000, PageNr: 2, PageSize: n };
}

function statusPage(n: number) {
  const QueryResults = Array.from({ length: n }, (_, i) => ({ HostName: `PC-${i}`, AgentVersion: '9.0.39.80', Infected: false }));
  return { QueryResults, ContinuationToken: 'next-tok-abc', ContinuationURI: 'https://unityapi.webrootcloudav.com/service/api/status/gsm/X?continuation=next-tok-abc', Count: n };
}

describe('truncation keeps pagination intact', () => {
  it('shrinks the item array on a page-number page and keeps TotalAvailable/PageNr/PageSize', () => {
    const body = endpointsPage(200);
    const out = renderSafe(body, CAP);
    expect(out.length).toBeLessThanOrEqual(CAP);
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ TotalAvailable: 5000, PageNr: 2, PageSize: 200, truncated: true, total_items_in_page: 200 });
    expect(parsed.returned_items).toBeGreaterThan(0);
    expect(parsed.returned_items).toBeLessThan(200);
    expect(parsed.Endpoints).toEqual(body.Endpoints.slice(0, parsed.returned_items));
    expect(parsed.truncation_hint).toMatch(/pageSize/);
  });

  it('shrinks the item array on a continuation page and keeps ContinuationToken', () => {
    const body = statusPage(300);
    const parsed = JSON.parse(renderSafe(body, CAP));
    expect(parsed).toMatchObject({ ContinuationToken: 'next-tok-abc', Count: 300, truncated: true, total_items_in_page: 300 });
    expect(parsed.QueryResults).toHaveLength(parsed.returned_items);
  });

  it('fits as many items as the cap allows (one more would not fit)', () => {
    const body = endpointsPage(200);
    const parsed = JSON.parse(renderSafe(body, CAP));
    const oneMore = { ...parsed, Endpoints: body.Endpoints.slice(0, parsed.returned_items + 1), returned_items: parsed.returned_items + 1 };
    expect(JSON.stringify(oneMore).length).toBeGreaterThan(CAP);
  });

  it('leaves pages under the cap unchanged', () => {
    const body = endpointsPage(3);
    expect(renderSafe(body, CAP)).toBe(JSON.stringify(body));
  });

  it('redacts before measuring, so secrets in items never reach the output', () => {
    const body = { Endpoints: Array.from({ length: 100 }, (_, i) => ({ id: `k${i}`, note: `leaked ${FAKE_CREDS.password}` })), PageNr: 1 };
    const out = renderSafe(body, CAP, [FAKE_CREDS.password]);
    expect(out).not.toContain(FAKE_CREDS.password);
    expect(JSON.parse(out)).toMatchObject({ PageNr: 1, truncated: true });
  });

  it('cuts a single oversized first item as marked text instead of returning an empty page', () => {
    const secret = FAKE_CREDS.password;
    const big = { EndpointId: 'ep-big', Notes: `${secret} ${'x'.repeat(CAP * 3)}` };
    const body = { Endpoints: [big, { EndpointId: 'ep-small' }], ContinuationToken: 'next-tok-abc', PageNr: 3 };
    const out = renderSafe(body, CAP, [secret]);
    expect(out.length).toBeLessThanOrEqual(CAP);
    expect(out).not.toContain(secret);
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ ContinuationToken: 'next-tok-abc', PageNr: 3, truncated: true, returned_items: 0, total_items_in_page: 2, Endpoints: [] });
    expect(parsed.truncated_item.startsWith('{"EndpointId":"ep-big","Notes":"[REDACTED] xxx')).toBe(true);
    expect(parsed.truncated_item.length).toBeGreaterThan(CAP / 2);
    expect(parsed.truncation_hint).toMatch(/truncated_item/);
  });

  it('string-truncates objects with more than one array or none', () => {
    expect(renderSafe({ a: ['x'.repeat(CAP)], b: ['y'] }, CAP)).toMatch(/\[truncated: \d+ more characters omitted/);
    expect(renderSafe({ id: 'c1', blob: 'x'.repeat(CAP * 2) }, CAP)).toMatch(/\[truncated: \d+ more characters omitted/);
  });
});

describe('truncation through a tool call', () => {
  beforeEach(() => {
    setEnvCreds();
    process.env.WEBROOT_MAX_RESPONSE_CHARS = String(CAP);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearEnvCreds();
    delete process.env.WEBROOT_MAX_RESPONSE_CHARS;
  });

  it('a large endpoints page still returns PageNr and TotalAvailable the model can page with', async () => {
    mockWebroot([api(() => jsonResponse(endpointsPage(500)))]);
    const res = await getDefaultToolset().dispatch('webroot_endpoints_list', { siteId: 's1', pageSize: 500 });
    expect(res.isError).toBeFalsy();
    expect(JSON.parse(textOf(res))).toMatchObject({ PageNr: 2, TotalAvailable: 5000, truncated: true, total_items_in_page: 500 });
  });

  it('a large agent status batch still returns ContinuationToken', async () => {
    mockWebroot([api(() => jsonResponse(statusPage(400)))]);
    const res = await getDefaultToolset().dispatch('webroot_agent_status_gsm', { batchSize: 1000 });
    expect(JSON.parse(textOf(res))).toMatchObject({ ContinuationToken: 'next-tok-abc', truncated: true });
  });
});
