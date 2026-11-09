/**
 * The 25 Webroot Unity API GET endpoints this server exposes, one tool each,
 * all read tier. Paths, parameter names, enums, and limits are copied from
 * the official OpenAPI definition (v1.0.26287.1,
 * https://unityapi.webrootcloudav.com/Docs/en/APIDoc/GetOpenAPI?exportFormat=json);
 * review changes against it line by line.
 *
 * Deliberately not exposed: every POST/PUT/PATCH/DELETE (agent commands,
 * deactivate/reactivate, site suspend/resume/convert, admin and policy
 * changes, DNSP mapping writes, ecom/shop, notification subscriptions,
 * SecureCloud), and GET .../webconsoleurl, which returns a short-lived
 * auto-login console URL (effectively a session credential).
 */
import { endpointTool, type Endpoint, type IntegerParam, type Param } from './endpoint.js';
import type { ToolDef } from './types.js';

// ---- shared parameters ----------------------------------------------------

const SITE_ID = 'Site ID (GUID), e.g. SiteId from webroot_sites_list.';
const ENDPOINT_ID = 'Endpoint ID (GUID), e.g. EndpointId from webroot_endpoints_list.';

const pageNr: IntegerParam = { type: 'integer', minimum: 1, description: 'Page number to return (default 1). Pass PageNr + 1 to get the next page.' };

function pageSize(description: string, minimum = 1, maximum?: number): IntegerParam {
  return { type: 'integer', minimum, maximum, description };
}

const date = (what: string): Param => ({ type: 'dateTime', description: `${what} (ISO 8601 date-time, e.g. 2026-10-01T00:00:00Z).` });

const ORDER_DIRECTION: Param = {
  type: 'string',
  enum: ['A', 'D'],
  description: 'Sort direction: A (ascending) or D (descending).',
};

const ENDPOINT_ORDER: Param = {
  type: 'string',
  enum: ['hostname', 'firstseen', 'lastseen', 'agentversion', 'lastinfected'],
  description: 'Field to sort by. Default hostname.',
};

const threatQuery: Record<string, Param> = {
  startDate: date('Only threat records at or after this time. Default: endDate minus 24 hours'),
  endDate: date('Only threat records at or before this time. Default: now'),
  returnedInfo: {
    type: 'string',
    enum: ['ExtendedInfo'],
    description: 'Set to ExtendedInfo to include extended threat details. Omit for general threat record information.',
  },
  pageSize: pageSize('Records per page (default 50).'),
  pageNr,
};

const COMMAND_FILTER: Param = {
  type: 'string',
  enum: ['scan', 'cleanup', 'uninstall', 'changekeycode', 'restart', 'deactivate', 'reactivate', 'sysisolate'],
  description: 'Only commands of this type (a history filter; nothing is issued).',
};

const COMMAND_STATE: Param = {
  type: 'string',
  enum: ['1', '2', '3', '4', '5', '6'],
  description: 'Only commands in this state: 1 elapsed, 2 not yet received, 3 executed, 4 scheduled, 5 cancelled, 6 failed.',
};

function commandQuery(withEndpointFilter: boolean): Record<string, Param> {
  return {
    ...(withEndpointFilter ? { endpointId: { type: 'string', description: 'Only commands for this endpoint ID.' } as Param } : {}),
    command: COMMAND_FILTER,
    commandState: COMMAND_STATE,
    startDate: date('Only commands issued at or after this time'),
    endDate: date('Only commands issued at or before this time'),
    order: { type: 'string', enum: ['daterequested', 'hostname', 'commandstate', 'command'], description: 'Field to sort by. Default daterequested.' },
    orderDirection: { ...ORDER_DIRECTION, description: 'Sort direction: A (ascending) or D (descending, the default).' },
    pageSize: pageSize('Records per page (default 50).'),
    pageNr,
  };
}

const AGENT_INFO_CLASSES = ['BasicInfo', 'ExtendedInfo', 'TimesAndStats', 'Scheduling', 'EnabledFeatures', 'SystemAnalyzer', 'OSAndVersions'] as const;

const agentStatusQuery: Record<string, Param> = {
  machineId: { type: 'string', description: 'Only the endpoint with this machine ID. Omit for all endpoints.' },
  returnedInfo: {
    type: 'csv',
    enum: AGENT_INFO_CLASSES,
    description: 'Classes of information to include. Omit for all classes. Asking for fewer classes keeps responses small.',
  },
  modifiedSince: date('Only status entries modified at or after this time'),
  batchSize: pageSize('Entries per request (1-1000, default 50; larger values are capped).', 1, 1000),
  continuation: {
    type: 'string',
    maxLength: 4096,
    description: 'Continuation token: pass ContinuationToken from the previous response to get the next batch. Omit for the first batch.',
  },
};

const ADMIN_PII_NOTE =
  'Returns user PII (names, email addresses, phone numbers, roles). Use only when the task needs to know who has console access.';

// ---- endpoints ------------------------------------------------------------

const ENDPOINTS: Endpoint[] = [
  {
    name: 'webroot_health_ping',
    description: 'Check that the Webroot Unity API is reachable. Unauthenticated and uses no credentials; use webroot_console_get to test the credentials themselves.',
    path: '/api/health/ping',
    public: true,
  },
  {
    name: 'webroot_console_get',
    description:
      "Get the MSP's GSM console: name, license type, seats allowed, total and deactivated sites, end date, and enabled modules. Also the authenticated connection test.",
    path: '/api/console/gsm/{gsmKey}',
  },
  {
    name: 'webroot_sites_list',
    description:
      'List every customer site under the GSM console: SiteId, name, AccountKeyCode (site keycode), total endpoints, devices allowed, PCs infected in the last 24 hours, deactivated/suspended state, end date, billing cycle, and policy. Not paginated. Start here to find a siteId.',
    path: '/api/console/gsm/{gsmKey}/sites',
  },
  {
    name: 'webroot_sites_get',
    description: 'Get one customer site, in the same shape as webroot_sites_list: keycode, total endpoints, devices allowed, deactivated/suspended state, end date, and policy.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}',
    pathParams: { siteId: SITE_ID },
  },
  {
    name: 'webroot_sites_lookup',
    description: "Resolve a site keycode to its site record, including the site's ID. Use it when you have a keycode from an agent or invoice but need the siteId.",
    path: '/api/console/gsm/{gsmKey}/lookupsite/{siteKeycode}',
    pathParams: { siteKeycode: 'Site keycode, e.g. 20A0-F5B2-7719-4424-B5BA.' },
  },
  {
    name: 'webroot_statistics_console_get',
    description:
      'Console-wide endpoint protection statistics: devices installed, infected, requiring attention, and with active threats, plus counts of active, trial, expired, expiring, suspended, and deactivated sites.',
    path: '/api/console/gsm/{gsmKey}/statistics/endpointprotection',
  },
  {
    name: 'webroot_statistics_site_get',
    description: 'Endpoint protection statistics for one site: devices installed, infected, requiring attention, and with active threats.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/statistics/endpointprotection',
    pathParams: { siteId: SITE_ID },
  },
  {
    name: 'webroot_endpoints_list',
    description:
      'List endpoints (protected devices) on a site, one page at a time: hostname, group, policy, agent version, last seen, infection state, OS, IPs, and current user. Paging: TotalAvailable, PageNr and PageSize are returned; request the next pageNr to continue.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/endpoints',
    pathParams: { siteId: SITE_ID },
    query: {
      type: { type: 'string', enum: ['active', 'deactivated'], description: 'Only active or only deactivated endpoints. Omit for both.' },
      hostName: { type: 'string', description: 'Only endpoints with this hostname.' },
      machineId: { type: 'string', description: 'Only the endpoint with this machine ID.' },
      order: ENDPOINT_ORDER,
      orderDirection: { ...ORDER_DIRECTION, description: 'Sort direction: A (ascending, the default) or D (descending).' },
      pageSize: pageSize('Records per page (default 50).'),
      pageNr,
    },
  },
  {
    name: 'webroot_endpoints_get',
    description: 'Get one endpoint: hostname, group, policy, agent version, first/last seen, last infected, OS, IPs, MAC, AD domain, and isolation status.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/endpoints/{endpointId}',
    pathParams: { siteId: SITE_ID, endpointId: ENDPOINT_ID },
  },
  {
    name: 'webroot_groups_list',
    description: 'List the endpoint groups on a site with their IDs, names, and policy.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/groups',
    pathParams: { siteId: SITE_ID },
  },
  {
    name: 'webroot_groups_list_endpoints',
    description: 'List the endpoints in one group on a site, one page at a time. Paging: TotalAvailable, PageNr and PageSize are returned; request the next pageNr to continue.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/groups/{groupId}/endpoints',
    pathParams: { siteId: SITE_ID, groupId: 'Group ID (GUID), e.g. GroupId from webroot_groups_list.' },
    query: {
      order: ENDPOINT_ORDER,
      orderDirection: { ...ORDER_DIRECTION, description: 'Sort direction: A (ascending, the default) or D (descending).' },
      pageSize: pageSize('Records per page (default 50).'),
      pageNr,
    },
  },
  {
    name: 'webroot_policies_list',
    description: 'List the global (GSM-level) endpoint protection policies with their IDs, names, and descriptions.',
    path: '/api/console/gsm/{gsmKey}/policies',
  },
  {
    name: 'webroot_policies_list_site',
    description: 'List the endpoint protection policies available on one site.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/policies',
    pathParams: { siteId: SITE_ID },
  },
  {
    name: 'webroot_threats_list_site',
    description:
      'Threat detection history for a site: endpoint and hostname, file name and path, malware group, and first/last seen. Defaults to the last 24 hours. Paging: MoreAvailable and PageNr are returned; request the next pageNr while MoreAvailable is true.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/threathistory',
    pathParams: { siteId: SITE_ID },
    query: threatQuery,
  },
  {
    name: 'webroot_threats_list_endpoint',
    description:
      'Threat detection history for one endpoint. Defaults to the last 24 hours. Paging: MoreAvailable and PageNr are returned; request the next pageNr while MoreAvailable is true.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/endpoints/{endpointId}/threathistory',
    pathParams: { siteId: SITE_ID, endpointId: ENDPOINT_ID },
    query: threatQuery,
  },
  {
    name: 'webroot_commands_list_site',
    description:
      'Audit history of agent commands (scan, cleanup, uninstall, restart, ...) issued on a site: endpoint, command, parameters, state, and dates. Read-only: this tool never issues commands. Paging: TotalAvailable and PageNr are returned.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/commands',
    pathParams: { siteId: SITE_ID },
    query: commandQuery(true),
  },
  {
    name: 'webroot_commands_list_endpoint',
    description:
      'Audit history of agent commands issued to one endpoint: command, parameters, state, and dates. Read-only: this tool never issues commands. Paging: TotalAvailable and PageNr are returned.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/endpoints/{endpointId}/commands',
    pathParams: { siteId: SITE_ID, endpointId: ENDPOINT_ID },
    query: commandQuery(false),
  },
  {
    name: 'webroot_admins_list',
    description: `List the GSM console administrators and their roles. ${ADMIN_PII_NOTE}`,
    path: '/api/console/gsm/{gsmKey}/admins',
  },
  {
    name: 'webroot_admins_list_site',
    description: `List the administrators with access to one site and their access level. ${ADMIN_PII_NOTE}`,
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/admins',
    pathParams: { siteId: SITE_ID },
  },
  {
    name: 'webroot_blockedurls_list',
    description:
      'Web Threat Shield URL actions (blocked or allowed URLs) recorded on endpoints in a site. Defaults to the last 24 hours. Paging: MoreAvailable and PageNr are returned; request the next pageNr while MoreAvailable is true.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/blockedurls/data',
    pathParams: { siteId: SITE_ID },
    query: {
      includeDeactivated: { type: 'boolean', description: 'Also include URL actions of endpoints that are now deactivated. Default false.' },
      includeHidden: { type: 'boolean', description: 'Also include URL actions of endpoints that are now hidden. Default false.' },
      pageNr,
      pageSize: pageSize('Entries per page (50-1000, default 100; larger values are capped).', 50, 1000),
      startDate: date('Start of the time range. Default: endDate minus 24 hours'),
      endDate: date('End of the time range. Default: now'),
    },
  },
  {
    name: 'webroot_dnsp_traffic_summary',
    description: 'DNS Protection traffic summary per site across the console: total, blocked, and risky DNS requests. Defaults to the last 24 hours.',
    path: '/api/console/gsm/{gsmKey}/dnsp/trafficsummary',
    query: {
      startDate: date('Start of the time range. Default: endDate minus 24 hours'),
      endDate: date('End of the time range. Default: now'),
    },
  },
  {
    name: 'webroot_dnsp_blocked_list',
    description:
      'DNS Protection requests blocked on a site: domain, category IDs, block reason ID, host, user, source IP, and time. Defaults to the last 24 hours. Paging: MoreAvailable and PageNr are returned; request the next pageNr while MoreAvailable is true.',
    path: '/api/console/gsm/{gsmKey}/sites/{siteId}/dnsp/blockedtraffic',
    pathParams: { siteId: SITE_ID },
    query: {
      startDate: date('Only blocked requests at or after this time. Default: endDate minus 24 hours'),
      endDate: date('Only blocked requests at or before this time. Default: now'),
      pageSize: pageSize('Records per page (100-10000, default 1000; larger values are capped).', 100, 10000),
      pageNr,
    },
  },
  {
    name: 'webroot_agent_status_gsm',
    description:
      'Agent status (SkyStatus) for every endpoint across all sites in the GSM console: hostname, agent version, OS, first/last seen, and the requested info classes (BasicInfo, TimesAndStats, EnabledFeatures, ...). Paging: pass ContinuationToken from the previous response as continuation; no token means the last batch.',
    path: '/api/status/gsm/{gsmKey}',
    query: agentStatusQuery,
  },
  {
    name: 'webroot_agent_status_site',
    description:
      'Agent status (SkyStatus) for every endpoint in one site, looked up by site keycode. Paging: pass ContinuationToken from the previous response as continuation; no token means the last batch.',
    path: '/api/status/site/{siteKeycode}',
    pathParams: { siteKeycode: 'Site keycode, e.g. AccountKeyCode from webroot_sites_list.' },
    query: agentStatusQuery,
  },
  {
    name: 'webroot_usage_sites_report',
    description:
      'Per-site endpoint usage report for the GSM console (site name, license type, endpoint counts) on a given date. Use it for billing reconciliation. Data for a day is usually ready during the following UTC day.',
    path: '/api/status/reporting/gsm/{gsmKey}/sites',
    query: {
      reportType: {
        type: 'string',
        enum: ['ActiveEndpoints', 'ActiveEndpointsWithoutHidden', 'EndpointsSeenInLast30Days'],
        description:
          'ActiveEndpoints: all active devices, hidden included. ActiveEndpointsWithoutHidden: active devices as the console shows them. EndpointsSeenInLast30Days (default): devices seen in the 30 days before effectiveDate.',
      },
      effectiveDate: date('The date the report refers to. Default: the most recent report'),
    },
  },
];

export const CATALOG_TOOLS: ToolDef[] = ENDPOINTS.map(endpointTool);
