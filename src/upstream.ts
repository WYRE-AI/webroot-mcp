/**
 * The single fetch path to Webroot, shared by the token request and every
 * API call. The host is a compile-time constant (never tenant-supplied), so
 * there is no base-URL, host-allowlist, or DNS-pinning layer; what remains is
 * the request contract:
 * - only https://unityapi.webrootcloudav.com is ever called;
 * - redirect: "manual" and every 3xx is an error, so credentials and tokens
 *   are never re-sent to another location;
 * - response bodies are bounded while streaming;
 * - vendor errors keep HTTP status, error code, description, and request id.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { maxUpstreamBytes, requestTimeoutMs } from './config.js';
import { WebrootApiError } from './types.js';
import { VERSION } from './version.js';

export const WEBROOT_ORIGIN = 'https://unityapi.webrootcloudav.com';
export const USER_AGENT = `webroot-mcp/${VERSION}`;

const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with the MCP request's cancellation signal, so upstream calls abort when the client cancels or disconnects. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

export interface UpstreamRequest {
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
}

/**
 * Sends one request and returns the parsed JSON body (null when empty).
 * `label` names the call in errors, e.g. "GET /api/console/gsm/{key}". It
 * must never contain a credential.
 */
export async function sendJson(url: URL, req: UpstreamRequest, label: string): Promise<unknown> {
  if (url.origin !== WEBROOT_ORIGIN) throw new WebrootApiError('Refusing to call a host other than the Webroot Unity API.');

  let res: Response;
  try {
    res = await fetch(url, { method: req.method, headers: req.headers, body: req.body, redirect: 'manual', signal: requestSignal() });
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new WebrootApiError(
      aborted ? 'The Webroot Unity API request timed out or was cancelled.' : 'Could not reach the Webroot Unity API (network error).',
    );
  }

  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    await res.body?.cancel().catch(() => undefined);
    throw new WebrootApiError(`Webroot Unity API answered ${label} with a redirect (HTTP ${res.status}); refusing to follow it.`, res.status);
  }
  if (!res.ok) throw await vendorError(res, label);

  const text = await readBoundedText(res, maxUpstreamBytes());
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new WebrootApiError(`Webroot Unity API returned a non-JSON body for ${label}.`, res.status, res.headers.get('x-wrrequestid') ?? undefined);
  }
}

const MAX_VENDOR_MESSAGE = 1000;

function firstString(obj: Record<string, unknown>, keys: string[]): string | undefined {
  for (const k of keys) if (typeof obj[k] === 'string' && obj[k]) return obj[k] as string;
  return undefined;
}

/**
 * Maps a non-2xx response. The Unity API answers
 * {"statusCode","requestId","error","error_description"} (observed) and
 * documents {"Error": "..."}; both are read. The request id falls back to
 * the x-wrrequestid response header.
 */
async function vendorError(res: Response, label: string): Promise<WebrootApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  let code: string | undefined;
  let message: string | undefined;
  let requestId: string | undefined;
  try {
    const parsed = JSON.parse(body) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      code = firstString(obj, ['error', 'Error']);
      message = firstString(obj, ['error_description', 'ErrorDescription', 'Message', 'message']);
      requestId = firstString(obj, ['requestId', 'RequestId']);
    }
  } catch {
    message = body.trim() || undefined;
  }
  requestId ??= res.headers.get('x-wrrequestid') ?? undefined;

  const status = res.status;
  const hint =
    status === 401
      ? ': the credentials or access token were rejected'
      : status === 403
        ? ': the console user or API client lacks the scope or site permission for this call'
        : status === 404
          ? ': resource not found'
          : status === 429
            ? ': rate limited'
            : '';
  const retryAfter = status === 429 ? Number.parseInt(res.headers.get('retry-after') ?? '', 10) : Number.NaN;
  const parts = [
    `Webroot Unity API error (HTTP ${status}${code ? ` ${code}` : ''})${hint} on ${label}.`,
    message ? message.slice(0, MAX_VENDOR_MESSAGE) : undefined,
    Number.isFinite(retryAfter) ? `Retry after ${retryAfter}s.` : undefined,
    requestId ? `(request_id: ${requestId})` : undefined,
  ];
  return new WebrootApiError(parts.filter(Boolean).join(' '), status, requestId, code);
}

/** Reads a response body as text, cancelling the stream as soon as it exceeds maxBytes. */
async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () =>
    new WebrootApiError(`Webroot Unity API response exceeded ${maxBytes} bytes; narrow the query with pageSize/batchSize or a shorter date range.`);
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
