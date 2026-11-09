#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// plus argument and credential handling. Makes no network call: the upstream
// host is fixed, so the only tool calls made here are ones the server must
// refuse before any request (a path traversal, a bad enum, a malformed GSM
// key). Upstream round-trips are covered by the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const FAKE = {
  WEBROOT_CLIENT_ID: 'smoke_client_id_not_real',
  WEBROOT_CLIENT_SECRET: 'smoke-client-secret-not-real-0000',
  WEBROOT_USERNAME: 'smoke-user@example.com',
  WEBROOT_PASSWORD: 'Smoke-Password-Not-Real-0000',
  WEBROOT_GSM_KEY: 'SMOK-EEEE-AAAA-BBBB-CCCC',
};

const EXPECTED = [
  'webroot_admins_list',
  'webroot_admins_list_site',
  'webroot_agent_status_gsm',
  'webroot_agent_status_site',
  'webroot_blockedurls_list',
  'webroot_commands_list_endpoint',
  'webroot_commands_list_site',
  'webroot_console_get',
  'webroot_dnsp_blocked_list',
  'webroot_dnsp_traffic_summary',
  'webroot_endpoints_get',
  'webroot_endpoints_list',
  'webroot_groups_list',
  'webroot_groups_list_endpoints',
  'webroot_health_ping',
  'webroot_policies_list',
  'webroot_policies_list_site',
  'webroot_sites_get',
  'webroot_sites_list',
  'webroot_sites_lookup',
  'webroot_statistics_console_get',
  'webroot_statistics_site_get',
  'webroot_threats_list_endpoint',
  'webroot_threats_list_site',
  'webroot_usage_sites_report',
];

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

async function withServer(env, fn) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['dist/index.js'],
    env: { PATH: process.env.PATH ?? '', LOG_LEVEL: 'error', ...env },
  });
  const client = new Client({ name: 'smoke', version: '0.0.0' });
  try {
    await client.connect(transport);
    await fn(client);
  } finally {
    await client.close().catch(() => {});
  }
}

function textOf(result) {
  return result.content?.[0]?.text ?? '';
}

function noLeak(text, label) {
  for (const value of [FAKE.WEBROOT_CLIENT_SECRET, FAKE.WEBROOT_PASSWORD]) {
    if (text.includes(value)) fail(`${label}: a credential leaked into tool output`);
  }
}

try {
  let count = 0;
  await withServer(FAKE, async (client) => {
    const { tools } = await client.listTools();
    count = tools.length;
    const names = tools.map((t) => t.name).sort();
    if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
    if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
    if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

    const traversal = await client.callTool({ name: 'webroot_endpoints_get', arguments: { siteId: '../admins', endpointId: 'x' } });
    if (!traversal.isError || !/siteId/.test(textOf(traversal))) fail(`path traversal was not refused: ${textOf(traversal).slice(0, 200)}`);
    noLeak(textOf(traversal), 'traversal');

    const badEnum = await client.callTool({ name: 'webroot_endpoints_list', arguments: { siteId: 's1', orderDirection: 'sideways' } });
    if (!badEnum.isError || !/orderDirection/.test(textOf(badEnum))) fail(`bad enum was not refused: ${textOf(badEnum).slice(0, 200)}`);

    const unknown = await client.callTool({ name: 'webroot_endpoints_deactivate', arguments: {} });
    if (!unknown.isError) fail('unknown tool did not error');
  });

  await withServer({ ...FAKE, WEBROOT_GSM_KEY: '../../admins' }, async (client) => {
    const refused = await client.callTool({ name: 'webroot_sites_list', arguments: {} });
    if (!refused.isError || !/GSM key/.test(textOf(refused))) fail(`malformed GSM key was not refused: ${textOf(refused).slice(0, 200)}`);
    noLeak(textOf(refused), 'bad GSM key');
  });

  if (!process.exitCode) console.log(`smoke-stdio: OK (${count} read-only tools; traversal, bad enum and malformed GSM key refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
}
