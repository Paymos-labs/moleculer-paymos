import {
  DEFAULT_MAX_RETRY_DELAY_MS,
  MAX_TIMER_DELAY_MS,
  PAYMOS_PROBLEM_TYPE_BASE,
} from "./constants.js";
import { isWellFormedUtf8String, safeJsonParse } from "./utf8.js";

export { DEFAULT_MAX_RETRY_DELAY_MS, MAX_TIMER_DELAY_MS, PAYMOS_PROBLEM_TYPE_BASE };

export interface PaymosProblemErrorItem {
  readonly code: string;
  readonly field?: string | null | undefined;
  readonly message: string;
}

export interface PaymosProblemDetails {
  type?: string | undefined;
  title?: string | undefined;
  status?: number | undefined;
  detail?: string | undefined;
  code?: string | undefined;
  field?: string | null | undefined;
  errors?: PaymosProblemErrorItem[] | undefined;
  trace_id?: string | undefined;
}

const REDACTED = "[REDACTED]";
const MAX_DECODE_PASSES = 6;
const SECRET_TOKEN_RE =
  /(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})/gi;
const AUTH_HEADER_TOKEN_RE = /(HMAC-SHA256\s+)([^\s,"'}\\;]+)/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))$/i;
const CONTROL_CHAR_STRIP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const CUSTOM_INSPECT_SYMBOL = Symbol.for("nodejs.util.inspect.custom");
const PRE_REDACTED_HEADERS = new WeakSet<Headers>();

interface TextSpan {
  start: number;
  end: number;
}

interface MappedDecodeState {
  readonly text: string;
  readonly starts: number[];
  readonly ends: number[];
}

function isHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp: number): boolean {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlOrLineSepCodePoint(cp: number): boolean {
  return (
    (cp >= 0x00 && cp <= 0x1f) ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0x2028 ||
    cp === 0x2029
  );
}

function parseHexSlice(str: string, start: number, len: number): number {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

/**
 * Pure ASCII-only lowercasing (`A`–`Z` -> `a`–`z`).
 * Guarantees output string length is strictly identical to input string length,
 * eliminating Unicode expansion drift (such as Turkish `'İ'` / `U+0130` -> `"i\u0307"`).
 */
export function toAsciiLowerCase(input: string): string {
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

/**
 * Strips raw C0 (`0x00..0x1F`), DEL (`0x7F`), C1 (`0x80..0x9F`), and Unicode
 * line/paragraph separators (`U+2028`, `U+2029`) to prevent log and terminal injection.
 */
export function stripControlChars(input: string): string {
  if (typeof input !== "string" || input.length === 0) return input;
  return input.replace(CONTROL_CHAR_STRIP_RE, "");
}

/**
 * Checks in O(1) whether index `idx` is a valid left boundary for a Paymos credential token.
 * Permits start-of-string, any non-word delimiter, or JSON/percent/hex/unicode control escapes
 * (`\n`, `\r`, `\t`, `\b`, `\f`, `%0A`, `%9B`, `\u000a`, `\u009b`, `\u2028`, `\u2029`, `\x0a`)
 * while preserving benign identifiers such as `foo_whsec_bar`.
 */
function isSecretStartBoundary(str: string, idx: number): boolean {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  // JSON/JS single-letter control escape immediately before the token (\n, \r, \t, \b, \f, \0, \v).
  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66 ||
      prevCode === 0x30 ||
      prevCode === 0x76)
  ) {
    return true;
  }

  // UTF-8 percent-encoded U+2028 (%e2%80%a8) or U+2029 (%e2%80%a9) immediately before the token.
  if (idx >= 9 && str.charCodeAt(idx - 9) === 0x25) {
    const seq = toAsciiLowerCase(str.slice(idx - 9, idx));
    if (seq === "%e2%80%a8" || seq === "%e2%80%a9") {
      return true;
    }
  }

  // Percent-encoded control char (%00..%1F, %7F..%9F) immediately before the token.
  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlOrLineSepCodePoint(cp)) return true;
  }

  // \xXX control char immediately before the token.
  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlOrLineSepCodePoint(cp)) return true;
  }

  // \uXXXX control char (C0, DEL, C1, U+2028, U+2029) immediately before the token.
  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlOrLineSepCodePoint(cp)) return true;
  }

  return false;
}

function isSecretEndBoundary(str: string, endIdx: number): boolean {
  if (endIdx >= str.length) return true;
  const ch = str.charCodeAt(endIdx);
  return !(
    isAsciiWordChar(ch) ||
    ch === 0x2b || // +
    ch === 0x2f || // /
    ch === 0x3d || // =
    ch === 0x2d // -
  );
}

/**
 * Performs a single strictly linear O(N) decode pass over printable ASCII escapes
 * (`\uXXXX`, `\u{...}`, `\xXX`, `\/`, and `%XX`), tracking exact `[origStart, origEnd)`
 * source spans for every emitted character. Control characters (C0, DEL, C1, U+2028, U+2029)
 * are never decoded.
 */
function decodeOnePass(state: MappedDecodeState): {
  readonly state: MappedDecodeState;
  readonly changed: boolean;
} {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      // Scan the full consecutive backslash run linearly (zero backtracking / zero O(N^2) ReDoS).
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        // \/ -> /
        if (nextCh === 0x2f) {
          outChars.push("/");
          outStarts.push(starts[i]!);
          outEnds.push(ends[j]!);
          changed = true;
          i = j + 1;
          continue;
        }

        // \xXX -> printable ASCII (0x20..0x7e)
        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 2]!);
            changed = true;
            i = j + 3;
            continue;
          }
        }

        // \u{X..XXXXXX} -> printable ASCII (0x20..0x7e)
        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 8);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= 6) {
            const cp = parseHexSlice(text, j + 2, hexLen);
            if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
              outChars.push(String.fromCharCode(cp));
              outStarts.push(starts[i]!);
              outEnds.push(ends[closeIdx]!);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }

        // \uXXXX -> printable ASCII (0x20..0x7e)
        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]!);
            outEnds.push(ends[j + 4]!);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push("\\");
        outStarts.push(starts[k]!);
        outEnds.push(ends[k]!);
      }
      i = j;
      continue;
    }

    // %XX -> printable ASCII (0x20..0x7e)
    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
        outChars.push(String.fromCharCode(cp));
        outStarts.push(starts[i]!);
        outEnds.push(ends[i + 2]!);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]!);
    outStarts.push(starts[i]!);
    outEnds.push(ends[i]!);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(""),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input: string): MappedDecodeState[] {
  const len = input.length;
  const starts = new Array<number>(len);
  const ends = new Array<number>(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }

  const initial: MappedDecodeState = { text: input, starts, ends };
  const states: MappedDecodeState[] = [initial];

  if (!input.includes("\\") && !input.includes("%")) {
    return states;
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function sortUniqueSecrets(secrets: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

function tryEncodeURIComponent(value: string): string | null {
  if (!isWellFormedUtf8String(value)) {
    return null;
  }
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function rfc3986FromEncoded(urlEncoded: string): string {
  return urlEncoded.replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function collectSubstringSpans(
  haystack: string,
  needle: string,
  caseInsensitive: boolean,
  starts: readonly number[],
  ends: readonly number[],
  spans: TextSpan[],
): void {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx];
      const end = ends[endIdx];
      if (
        typeof start === "number" &&
        typeof end === "number" &&
        Number.isFinite(start) &&
        Number.isFinite(end) &&
        end > start
      ) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(
  state: MappedDecodeState,
  sortedSecrets: readonly string[],
  spans: TextSpan[],
): void {
  const { text, starts, ends } = state;

  // 1. Explicit secrets (longest first: verbatim, JSON-escaped, slash-escaped, URL/RFC3986-encoded).
  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
    }
    if (secret.includes("/")) {
      collectSubstringSpans(text, secret.split("/").join("\\/"), false, starts, ends, spans);
    }
    const urlEncoded = tryEncodeURIComponent(secret);
    if (urlEncoded !== null) {
      if (urlEncoded !== secret) {
        collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
      }
      const rfc3986 = rfc3986FromEncoded(urlEncoded);
      if (rfc3986 !== urlEncoded && rfc3986 !== secret) {
        collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
      }
    }
  }

  // 2. Authorization HMAC-SHA256 credential token (keeps "HMAC-SHA256 " scheme label intact).
  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const prefixLen = match[1]!.length;
    const tokenLen = match[2]!.length;
    if (tokenLen > 0) {
      const tokenStart = match.index + prefixLen;
      const tokenEnd = tokenStart + tokenLen - 1;
      spans.push({ start: starts[tokenStart]!, end: ends[tokenEnd]! });
    }
  }

  // 3. Recognizable Paymos credential prefixes (pk_*, rk_*, sk_*, whsec_*).
  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    const matchEndExclusive = matchStart + match[0].length;
    if (isSecretStartBoundary(text, matchStart) && isSecretEndBoundary(text, matchEndExclusive)) {
      spans.push({ start: starts[matchStart]!, end: ends[matchEndExclusive - 1]! });
    }
  }
}

function mergeSpans(spans: TextSpan[]): TextSpan[] {
  const valid: TextSpan[] = [];
  for (const s of spans) {
    if (
      typeof s.start === "number" &&
      typeof s.end === "number" &&
      Number.isFinite(s.start) &&
      Number.isFinite(s.end) &&
      s.start >= 0 &&
      s.end > s.start
    ) {
      valid.push({ start: s.start, end: s.end });
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged: TextSpan[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (current.start <= last.end) {
      if (current.end > last.end) {
        last.end = current.end;
      }
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Redacts explicit secret values and recognizable Paymos credential patterns (`pk_*`, `rk_*`,
 * `sk_*`, `whsec_*`, `HMAC-SHA256 ...`) across verbatim, JSON-escaped, `\uXXXX`, `\u{...}`,
 * `\xXX`, multi-level `\u005cu00XX` / `\u005cxXX`, `\/`, and URL/percent-encoded representations
 * in strictly linear O(N) time with ASCII-only lowercasing (immune to Turkish `'İ'` drift),
 * and strips raw C0/DEL/C1 control characters and `U+2028`/`U+2029` separators.
 */
export function redactSecrets(input: string, secrets: readonly string[] = []): string {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }

  const sortedSecrets = sortUniqueSecrets(secrets);
  const states = buildDecodedStates(input);
  const spans: TextSpan[] = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }

  if (spans.length === 0) {
    return stripControlChars(input);
  }

  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return stripControlChars(input);
  }
  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      out += input.slice(cursor, span.start);
    }
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) {
    out += input.slice(cursor);
  }
  return stripControlChars(out);
}

/**
 * Deeply scrubs strings and sensitive keys in an arbitrary data object/array
 * (bounded depth + cycle-safe) so error `.data` payloads never leak secrets.
 */
export function redactValue(
  value: unknown,
  secrets: readonly string[] = [],
  depth = 0,
  seen = new WeakSet<object>(),
): unknown {
  if (typeof value === "string") {
    return redactSecrets(value, secrets);
  }
  if (value === null || value === undefined || typeof value !== "object") {
    return value;
  }
  if (value instanceof Uint8Array) {
    return REDACTED;
  }
  if (depth >= 8) {
    return REDACTED;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, secrets, depth + 1, seen));
  }

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    const lowerKey = toAsciiLowerCase(key);
    if (
      SENSITIVE_HEADER_RE.test(key) ||
      lowerKey.includes("secret") ||
      lowerKey.includes("apikey") ||
      lowerKey.includes("api_key") ||
      lowerKey.includes("paymentkey") ||
      lowerKey.includes("payoutkey") ||
      lowerKey.includes("password")
    ) {
      out[key] = REDACTED;
    } else {
      out[key] = redactValue((value as Record<string, unknown>)[key], secrets, depth + 1, seen);
    }
  }
  return out;
}

/**
 * Produces a sanitized copy of HTTP headers with credential and signature headers redacted.
 */
export function sanitizeHeaders(headers: Headers, secrets: readonly string[] = []): Headers {
  const safe = new Headers();
  headers.forEach((value, key) => {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe.set(key, REDACTED);
    } else {
      safe.set(key, redactSecrets(value, secrets));
    }
  });
  return safe;
}

/**
 * Wraps an arbitrary error cause so raw credential strings or socket metadata cannot leak.
 */
export function sanitizeErrorCause(
  cause: unknown,
  secrets: readonly string[] = [],
): Error | undefined {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(redactSecrets(cause.message, secrets));
    safeCause.name = redactSecrets(cause.name || "Error", secrets);
    return safeCause;
  }
  let serialized: string;
  try {
    serialized = String(cause);
  } catch {
    serialized = "[Unserializable error cause]";
  }
  return new Error(redactSecrets(serialized, secrets));
}

export function normalizeProblemErrors(
  rawErrors: unknown,
  secrets: readonly string[] = [],
): PaymosProblemErrorItem[] {
  if (!Array.isArray(rawErrors)) return [];
  const valid: PaymosProblemErrorItem[] = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    const code = typeof record.code === "string" ? redactSecrets(record.code, secrets) : "";
    const message =
      typeof record.message === "string" ? redactSecrets(record.message, secrets) : "";
    const field =
      typeof record.field === "string"
        ? redactSecrets(record.field, secrets)
        : record.field === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function redactProblemDetails(
  problem: PaymosProblemDetails | null,
  secrets: readonly string[] = [],
): PaymosProblemDetails | null {
  if (problem === null || typeof problem !== "object" || Array.isArray(problem)) {
    return null;
  }
  const cloned: PaymosProblemDetails = {};
  if (typeof problem.type === "string") cloned.type = redactSecrets(problem.type, secrets);
  if (typeof problem.title === "string") cloned.title = redactSecrets(problem.title, secrets);
  if (typeof problem.status === "number" && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === "string") cloned.detail = redactSecrets(problem.detail, secrets);
  if (typeof problem.code === "string") cloned.code = redactSecrets(problem.code, secrets);
  if (typeof problem.field === "string") {
    cloned.field = redactSecrets(problem.field, secrets);
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === "string") {
    cloned.trace_id = redactSecrets(problem.trace_id, secrets);
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  }
  return cloned;
}

export function parseProblemDetails(
  rawBody: string,
  secrets: readonly string[] = [],
): PaymosProblemDetails | null {
  if (typeof rawBody !== "string" || rawBody.trim() === "") return null;
  try {
    const parsed: unknown = safeJsonParse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed as PaymosProblemDetails, secrets);
  } catch {
    return null;
  }
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into non-negative seconds.
 */
function parseRetryAfterSecondsUnbounded(
  headerValue: string | null,
  nowMs = Date.now(),
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isSafeInteger(seconds) && seconds >= 0 ? seconds : null;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.max(0, Math.ceil((dateMs - nowMs) / 1000));
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into bounded milliseconds
 * suitable for retry sleep timers.
 */
export function parseRetryAfterMs(
  headerValue: string | null,
  nowMs = Date.now(),
  maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
): number | null {
  if (!headerValue) return null;
  const effectiveCap =
    Number.isFinite(maxDelayMs) && maxDelayMs >= 0
      ? Math.min(Math.floor(maxDelayMs), MAX_TIMER_DELAY_MS)
      : DEFAULT_MAX_RETRY_DELAY_MS;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) {
      return effectiveCap;
    }
    const delayMs = seconds * 1000;
    if (!Number.isFinite(delayMs) || delayMs > effectiveCap) {
      return effectiveCap;
    }
    return delayMs;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, dateMs - nowMs), effectiveCap);
}

export interface PaymosErrorOptions {
  readonly cause?: unknown;
  readonly secrets?: readonly string[] | undefined;
}

export class PaymosError extends Error {
  constructor(message: string, options?: PaymosErrorOptions) {
    const secrets = options?.secrets ?? [];
    const safeMessage = redactSecrets(message, secrets);
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    const base: Record<string, unknown> = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }
}

export class PaymosConfigurationError extends PaymosError {}

export type PaymosWebhookSignatureFailureReason =
  | "empty_secret"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "invalid_body"
  | "missing_signature"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export class PaymosWebhookSignatureError extends PaymosError {
  readonly reason: PaymosWebhookSignatureFailureReason;

  constructor(
    reason: PaymosWebhookSignatureFailureReason,
    message: string,
    options?: PaymosErrorOptions,
  ) {
    super(message, options);
    this.reason = reason;
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      reason: this.reason,
    };
  }
}

export type PaymosWebhookPayloadFailureReason =
  | "invalid_utf8"
  | "invalid_json"
  | "invalid_payload";

export class PaymosWebhookPayloadError extends PaymosError {
  readonly reason: PaymosWebhookPayloadFailureReason;

  constructor(
    reason: PaymosWebhookPayloadFailureReason,
    message: string,
    options?: PaymosErrorOptions,
  ) {
    super(message, options);
    this.reason = reason;
  }

  override toJSON(): Record<string, unknown> {
    return {
      ...super.toJSON(),
      reason: this.reason,
    };
  }
}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly type: string | undefined;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly field: string | null | undefined;
  readonly errors: readonly PaymosProblemErrorItem[];
  readonly traceId: string | undefined;
  readonly problem: PaymosProblemDetails | null;
  readonly headers: Headers;
  readonly rawBody: string;

  constructor(
    status: number,
    message: string,
    problem: PaymosProblemDetails | null,
    headers: Headers,
    rawBody: string,
    secrets: readonly string[] = [],
  ) {
    const isPreRedacted = PRE_REDACTED_HEADERS.delete(headers);
    super(message, { secrets });
    const safeProblem = isPreRedacted ? problem : redactProblemDetails(problem, secrets);
    this.status = status;
    this.problem = safeProblem;
    this.type = safeProblem?.type;
    this.code = safeProblem?.code;
    this.title = safeProblem?.title;
    this.detail = safeProblem?.detail;
    this.field = safeProblem?.field;
    this.errors = safeProblem?.errors ?? [];
    this.traceId = safeProblem?.trace_id;
    this.headers = isPreRedacted ? headers : sanitizeHeaders(headers, secrets);
    this.rawBody = isPreRedacted ? rawBody : redactSecrets(rawBody, secrets);
  }

  get retryAfterSeconds(): number | null {
    return parseRetryAfterSecondsUnbounded(this.headers.get("retry-after"));
  }

  toProblemDetails(): Required<Pick<PaymosProblemDetails, "type" | "title" | "status" | "detail" | "code">> {
    const code = this.code || "paymos_api_error";
    return {
      type: this.type || `${PAYMOS_PROBLEM_TYPE_BASE}${code}`,
      title: this.title || "Paymos API Error",
      status: this.status,
      detail: this.detail || this.message,
      code,
    };
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      type: this.type,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      message: this.message,
    };
  }
}

export function buildApiError(
  status: number,
  rawBody: string,
  headers: Headers,
  secrets: readonly string[] = [],
): PaymosApiError {
  const problem = parseProblemDetails(rawBody, secrets);
  const safeBody = redactSecrets(rawBody, secrets);
  const safeHeaders = sanitizeHeaders(headers, secrets);
  PRE_REDACTED_HEADERS.add(safeHeaders);
  if (problem) {
    const normalizedErrors = problem.errors ?? [];
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
        : "";
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status})`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, safeHeaders, safeBody, secrets);
  }
  return new PaymosApiError(
    status,
    `Paymos API returned HTTP ${status}.`,
    null,
    safeHeaders,
    safeBody,
    secrets,
  );
}
