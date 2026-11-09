/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * Unity API responses legitimately carry keycodes, machine IDs, and admin
 * emails, so key-name redaction is limited to exact credential names; the
 * credentials in use (client ID/secret, password, access and refresh tokens)
 * are caught by exact match, and any bearer/basic/JWT-shaped value by shape.
 */

export const REDACTED = '[REDACTED]';

/** Normalized (lower-case, no `_`/`-`) key names whose string values are credentials. */
const SENSITIVE_KEYS = new Set([
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'password',
  'secret',
  'authorization',
  'xwebrootclientsecret',
  'xwebrootpassword',
]);

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[_-]/g, ''));
}

/** Recursively replaces string values under credential-named keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveKey(key) && typeof v === 'string' && v.length > 0 ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

const TEXT_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return out;
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with pageSize/batchSize, filters, or a shorter date range.]`;
}

/** The single array-valued top-level field of a Unity API list page (Sites, Endpoints, QueryResults, ...), if exactly one. */
function pageItemsKey(value: unknown): string | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const arrays = Object.entries(value as Record<string, unknown>).filter(([, v]) => Array.isArray(v));
  return arrays.length === 1 ? arrays[0][0] : undefined;
}

/**
 * Fits a list page under the cap by dropping items from the end of its one
 * array while keeping every other field (TotalAvailable, PageNr,
 * MoreAvailable, ContinuationToken, ...), so the model can still page.
 * Returns undefined when even an empty array does not fit.
 */
function shrinkPage(page: Record<string, unknown>, key: string, maxChars: number, render: (v: unknown) => string): string | undefined {
  const items = page[key] as unknown[];
  const total = items.length;
  const build = (n: number) =>
    render({
      ...page,
      [key]: items.slice(0, n),
      truncated: true,
      returned_items: n,
      total_items_in_page: total,
      truncation_hint:
        `Only the first ${n} of ${total} ${key} in this page fit in the response. Moving to the next page skips the rest: ` +
        `to see them, repeat this request with a smaller pageSize/batchSize (at most ${Math.max(n, 1)}).`,
    });
  if (build(0).length > maxChars) return undefined;
  // Output length only grows with n, so binary-search the largest n that fits.
  let lo = 0;
  let hi = total - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (build(mid).length <= maxChars) lo = mid;
    else hi = mid - 1;
  }
  return build(lo);
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. An oversized list page is
 * shrunk structurally (paging fields kept); anything else is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  if (typeof value === 'string') return truncate(redactText(value, knownSecrets), maxChars);
  const render = (v: unknown) => redactText(JSON.stringify(v) ?? 'null', knownSecrets);
  const redacted = redactValue(value);
  const text = render(redacted);
  if (text.length <= maxChars) return text;
  const key = pageItemsKey(redacted);
  return (key && shrinkPage(redacted as Record<string, unknown>, key, maxChars, render)) || truncate(text, maxChars);
}
