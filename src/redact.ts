/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * Unity API responses legitimately carry keycodes, machine IDs, and admin
 * emails, so key-name redaction is limited to exact credential names; the
 * credentials in use (client ID/secret, password, access and refresh tokens)
 * are caught by exact match, and any bearer/basic/JWT-shaped value by shape.
 *
 * Everything here runs on upstream- and caller-controlled text, so it must
 * stay linear in the input length: no backtracking-prone patterns.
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

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped tokens: three consecutive dot-separated segments of
 * [A-Za-z0-9_-], the first counted from an "eyJ" and each at least 8
 * characters after it (so "eyJ" + 8, 8, 8). No word boundary is needed: a
 * token glued to other text still matches, and the text before its "eyJ" is
 * kept.
 *
 * Every segment of a run is tried as a header, including the last segment of
 * a token just matched, so a JWT glued to the one before it (signature
 * running straight into the next "eyJ") is redacted too. Overlapping matches
 * merge into one [REDACTED].
 *
 * One forward pass, O(n): each maximal run of [A-Za-z0-9_.-] is scanned once
 * to record its segment bounds, each segment is searched for "eyJ" at most
 * once and only within itself, and untouched text is copied in slices. The
 * regex eyJ[...]{8,}\.[...]{8,}\.[...]{8,} it replaces retried from every
 * "eyJ" of a long run, which is quadratic (a 1 MB "-eyJ-eyJ..." took minutes).
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out` (or redacted)
  const starts: number[] = [];
  const ends: number[] = [];
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    starts.length = 0;
    ends.length = 0;
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);
    for (let k = 0; k + 2 < starts.length; k++) {
      if (ends[k + 1] - starts[k + 1] < 8 || ends[k + 2] - starts[k + 2] < 8) continue;
      const at = findEyJ(text, starts[k], ends[k]);
      if (at < 0 || ends[k] - at < 11) continue;
      if (at >= copied) out.push(text.slice(copied, at), REDACTED);
      copied = ends[k + 2];
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

/**
 * Linear by construction: each pattern starts at a literal word and its
 * quantified classes are disjoint from what follows them, so a failed attempt
 * never backtracks into a nested or overlapping repeat.
 */
const TEXT_PATTERNS: RegExp[] = [/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}/g];

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return redactJwts(out);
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

/** Largest n in [lo, hi] with fits(n), given fits(lo) and that fits only turns false as n grows. */
function largestFitting(lo: number, hi: number, fits: (n: number) => boolean): number {
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/**
 * Fits a list page under the cap by dropping items from the end of its one
 * array while keeping every other field (TotalAvailable, PageNr,
 * MoreAvailable, ContinuationToken, ...), so the model can still page. When
 * not even the first item fits, it is returned cut, as text, in
 * `truncated_item` instead of an empty page. Returns undefined when not even
 * the paging fields fit.
 *
 * The other fields and each item are serialized and redacted once, up front;
 * the binary search then only joins already-redacted slices. Redacting the
 * pieces separately matches redacting the whole text: they are joined by
 * JSON punctuation outside any string, which no redaction pattern (and no
 * token-shaped secret) crosses. The array is written last.
 */
function shrinkPage(page: Record<string, unknown>, key: string, maxChars: number, redact: (s: string) => string): string | undefined {
  const all = page[key] as unknown[];
  const total = all.length;
  const fields = redact(JSON.stringify({ ...page, [key]: undefined })).slice(1, -1);
  const items = all.map((v) => redact(JSON.stringify(v) ?? 'null'));
  const build = (n: number, cut?: string) => {
    const hint =
      cut === undefined
        ? `Only the first ${n} of ${total} ${key} in this page fit in the response. Moving to the next page skips the rest: ` +
          `to see them, repeat this request with a smaller pageSize/batchSize (at most ${Math.max(n, 1)}).`
        : `The first of ${total} ${key} in this page is larger than the response limit on its own, so truncated_item holds ` +
          `its first ${cut.length} of ${items[0].length} characters as text (not valid JSON). Moving to the next page skips the rest: ` +
          `to see them, repeat this request with pageSize/batchSize 1 or narrower filters.`;
    const meta = redact(JSON.stringify({ truncated: true, returned_items: n, total_items_in_page: total, truncation_hint: hint })).slice(1, -1);
    const tail = cut === undefined ? '' : `,"truncated_item":${JSON.stringify(cut)}`;
    return `{${fields ? `${fields},` : ''}${meta},${JSON.stringify(key)}:[${items.slice(0, n).join(',')}]${tail}}`;
  };
  if (build(0).length > maxChars) return undefined;
  // Output length only grows with n, so binary-search the largest n that fits.
  const n = largestFitting(0, total - 1, (m) => build(m).length <= maxChars);
  if (n > 0 || total === 0) return build(n);
  // Not even one item fits: cut the first one as text. Its escaped length grows with the cut, and never exceeds maxChars chars.
  const fitsCut = (m: number) => build(0, items[0].slice(0, m)).length <= maxChars;
  if (!fitsCut(0)) return build(0);
  return build(0, items[0].slice(0, largestFitting(0, Math.min(items[0].length, maxChars), fitsCut)));
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. An oversized list page is
 * shrunk structurally (paging fields kept); anything else is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  const redact = (text: string) => redactText(text, knownSecrets);
  if (typeof value === 'string') return truncate(redact(value), maxChars);
  const redacted = redactValue(value);
  const text = redact(JSON.stringify(redacted) ?? 'null');
  if (text.length <= maxChars) return text;
  const key = pageItemsKey(redacted);
  return (key && shrinkPage(redacted as Record<string, unknown>, key, maxChars, redact)) || truncate(text, maxChars);
}
