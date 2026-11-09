/**
 * Builds a read-only tool from a declarative description of one Unity API
 * GET endpoint, so every tool validates, encodes, and sends parameters the
 * same way:
 * - `{gsmKey}` in a path is always the credential's GSM key, never an
 *   argument, so a model cannot point a call at another console;
 * - every other `{name}` is a required ID, validated and percent-encoded;
 * - `csv` params are a string array sent as one comma-separated value (the
 *   Unity API has no bracket/repeated array parameters);
 * - integers are checked against the documented minimum and capped at the
 *   documented maximum; enums and date-times are validated locally.
 */
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { webrootGet, type QueryValue } from '../client.js';
import { ArgumentError, CredentialError } from '../types.js';
import { pathSegment } from '../validate.js';
import type { ToolArgs, ToolDef } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

type Common = { description: string; required?: boolean };

export type StringParam = Common & { type: 'string'; enum?: readonly string[]; maxLength?: number };
export type IntegerParam = Common & { type: 'integer'; minimum: number; maximum?: number };

export type Param =
  | StringParam
  | IntegerParam
  | (Common & { type: 'boolean' })
  | (Common & { type: 'dateTime' })
  | (Common & { type: 'csv'; enum: readonly string[] });

export interface Endpoint {
  name: string;
  description: string;
  /** API path under /service, e.g. `/api/console/gsm/{gsmKey}/sites/{siteId}`. */
  path: string;
  /** Description for each `{placeholder}` in `path` other than `{gsmKey}`. */
  pathParams?: Record<string, string>;
  /** In the order the vendor documents them; sent in this order. */
  query?: Record<string, Param>;
  /** Unauthenticated endpoint (health ping only). */
  public?: boolean;
}

const MAX_STRING = 1000;
const MAX_ARRAY_ITEMS = 20;
const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:?\d{2})?)?$/;
const CREDENTIAL_PLACEHOLDER = 'gsmKey';

function schemaFor(p: Param): Record<string, unknown> {
  switch (p.type) {
    case 'string':
      return { type: 'string', description: p.description, ...(p.enum ? { enum: [...p.enum] } : { maxLength: p.maxLength ?? MAX_STRING }) };
    case 'integer':
      return { type: 'integer', description: p.description, minimum: p.minimum, ...(p.maximum !== undefined ? { maximum: p.maximum } : {}) };
    case 'boolean':
      return { type: 'boolean', description: p.description };
    case 'dateTime':
      return { type: 'string', format: 'date-time', description: p.description, maxLength: 40 };
    case 'csv':
      return { type: 'array', description: p.description, maxItems: MAX_ARRAY_ITEMS, uniqueItems: true, items: { type: 'string', enum: [...p.enum] } };
  }
}

function checkString(value: unknown, key: string, allowed?: readonly string[], maxLength = MAX_STRING): string {
  if (typeof value !== 'string' || value.trim() === '') throw new ArgumentError(`"${key}" must be a non-empty string.`);
  const s = value.trim();
  if (s.length > maxLength) throw new ArgumentError(`"${key}" is too long (max ${maxLength}).`);
  if (allowed && !allowed.includes(s)) throw new ArgumentError(`"${key}" must be one of: ${allowed.join(', ')}.`);
  return s;
}

function queryValue(key: string, p: Param, value: unknown): QueryValue | undefined {
  switch (p.type) {
    case 'string':
      return checkString(value, key, p.enum, p.maxLength);
    case 'integer': {
      const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
      if (typeof n !== 'number' || !Number.isInteger(n)) throw new ArgumentError(`"${key}" must be an integer.`);
      if (n < p.minimum) throw new ArgumentError(`"${key}" must be at least ${p.minimum}.`);
      return p.maximum !== undefined ? Math.min(n, p.maximum) : n;
    }
    case 'boolean':
      if (typeof value !== 'boolean') throw new ArgumentError(`"${key}" must be true or false.`);
      return value;
    case 'dateTime': {
      const s = checkString(value, key, undefined, 40);
      if (!ISO_DATE_TIME.test(s) || Number.isNaN(Date.parse(s))) {
        throw new ArgumentError(`"${key}" must be an ISO 8601 date-time, e.g. 2026-10-01T00:00:00Z.`);
      }
      return s;
    }
    case 'csv': {
      if (!Array.isArray(value)) throw new ArgumentError(`"${key}" must be an array of strings.`);
      if (value.length > MAX_ARRAY_ITEMS) throw new ArgumentError(`"${key}" accepts at most ${MAX_ARRAY_ITEMS} values.`);
      const items = [...new Set(value.map((item, i) => checkString(item, `${key}[${i}]`, p.enum)))];
      return items.length > 0 ? items.join(',') : undefined;
    }
  }
}

export function endpointTool(spec: Endpoint): ToolDef {
  const pathParams = spec.pathParams ?? {};
  const placeholders = [...spec.path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).filter((p) => p !== CREDENTIAL_PLACEHOLDER);
  if (placeholders.join() !== Object.keys(pathParams).join()) {
    throw new Error(`${spec.name}: pathParams must match the placeholders in ${spec.path}.`);
  }
  if (spec.public && spec.path.includes(`{${CREDENTIAL_PLACEHOLDER}}`)) throw new Error(`${spec.name}: a public endpoint cannot use the GSM key.`);
  const query = spec.query ?? {};
  for (const key of Object.keys(query)) {
    if (key in pathParams || key === CREDENTIAL_PLACEHOLDER) throw new Error(`${spec.name}: "${key}" cannot be both a path and a query parameter.`);
  }

  const properties: Record<string, object> = {};
  for (const [key, description] of Object.entries(pathParams)) properties[key] = { type: 'string', minLength: 1, maxLength: 256, description };
  for (const [key, p] of Object.entries(query)) properties[key] = schemaFor(p);
  const required = [...placeholders, ...Object.entries(query).filter(([, p]) => p.required).map(([key]) => key)];

  const tool: Tool = {
    name: spec.name,
    description: spec.description,
    inputSchema: { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false },
    annotations: READ_ONLY,
  };

  return {
    tier: 'read',
    tool,
    public: spec.public,
    handler: (args: ToolArgs, creds) => {
      const path = spec.path.replace(/\{(\w+)\}/g, (_match, key: string) => {
        if (key !== CREDENTIAL_PLACEHOLDER) return pathSegment(args[key], key);
        if (!creds) throw new CredentialError('No Webroot GSM key for this call.');
        return pathSegment(creds.gsmKey, 'GSM key');
      });
      const params: Record<string, QueryValue | undefined> = {};
      for (const [key, p] of Object.entries(query)) {
        const value = args[key];
        if (value === undefined || value === null) {
          if (p.required) throw new ArgumentError(`"${key}" is required.`);
          continue;
        }
        params[key] = queryValue(key, p, value);
      }
      return webrootGet(creds, { path, query: params, auth: !spec.public });
    },
  };
}
