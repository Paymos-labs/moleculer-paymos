import { createHash, createHmac } from "node:crypto";
import { PAYMOS_TIMESTAMP_HEADER } from "./constants.js";
import { PaymosConfigurationError } from "./errors.js";
import type { QueryParamsInput } from "./types.js";
import { isWellFormedUtf8String } from "./utf8.js";

export interface SignRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly timestamp: string | number;
  readonly method: string;
  readonly path: string;
  readonly query?: string | QueryParamsInput | undefined;
  readonly body?: string | Uint8Array | undefined;
}

export interface SignedRequestHeaders {
  readonly timestamp: string;
  readonly bodyHash: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: {
    readonly Authorization: string;
    readonly [PAYMOS_TIMESTAMP_HEADER]: string;
  };
}

const PRINTABLE_ASCII_API_KEY_RE = /^[\x21-\x39\x3b-\x7e]+$/;
const PRINTABLE_ASCII_SECRET_RE = /^[\x20-\x7e]+$/;
const SK_PREFIX_RE = /^sk_/i;
const VALID_SK_SECRET_RE = /^sk_(?:test|live)_[\x21-\x7e]+$/i;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const PATH_SEGMENT_FORBIDDEN_RE = /[\u0000-\u001f\u007f/\\?#]/;

/**
 * RFC 3986 percent-encoding (also encodes `!`, `'`, `(`, `)`, `*`).
 * Rejects unpaired UTF-16 surrogates cleanly with `PaymosConfigurationError` (maps to HTTP 400).
 */
export function rfc3986Encode(value: string): string {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new PaymosConfigurationError(
      "URI component must be a well-formed UTF-8 string without unpaired UTF-16 surrogates.",
    );
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Validates and encodes a single URI path segment using RFC 3986 rules.
 * Rejects empty values, path separators, traversal segments (`.` / `..`), and control characters.
 */
export function encodePathSegment(value: string, fieldName = "id"): string {
  if (typeof value !== "string") {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`);
  }
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "." ||
    trimmed === ".." ||
    PATH_SEGMENT_FORBIDDEN_RE.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a valid path segment without '/', '\\', '?', '#', '.', '..', or control characters.`,
    );
  }
  return rfc3986Encode(trimmed);
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Builds a canonical Paymos query string with RFC 3986 encoding, sorted keys,
 * sorted repeated values, and a leading `?` when non-empty.
 */
export function buildCanonicalQuery(params: QueryParamsInput): string {
  const parts: string[] = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map<string, string[]>();
    for (const [key, value] of params.entries()) {
      const existing = grouped.get(key);
      if (existing) {
        existing.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }
    for (const key of [...grouped.keys()].sort(compareAscii)) {
      const values = [...grouped.get(key)!].sort(compareAscii);
      for (const value of values) {
        if (value === "") {
          throw new PaymosConfigurationError(`Invalid empty Paymos query filter value for: ${key}`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }
    return parts.length === 0 ? "" : `?${parts.join("&")}`;
  }

  for (const key of Object.keys(params).sort(compareAscii)) {
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    const values = Array.isArray(raw) ? [...raw].map(String).sort(compareAscii) : [String(raw)];
    if (values.length === 0) {
      throw new PaymosConfigurationError(`Paymos query filter cannot be empty: ${key}`);
    }
    for (const value of values) {
      if (value === "") {
        throw new PaymosConfigurationError(`Invalid empty Paymos query filter value for: ${key}`);
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? "" : `?${parts.join("&")}`;
}

/**
 * Normalizes a raw query string for signing and transport.
 * Ensures a leading `?` when non-empty and rejects `#` or control characters.
 */
export function normalizeRawQueryString(query?: string): string {
  if (query === undefined || query === "" || query === "?") {
    return "";
  }
  if (typeof query !== "string" || CONTROL_CHARS_RE.test(query) || query.includes("#")) {
    throw new PaymosConfigurationError("Request query must not contain '#' or control characters.");
  }
  return query.startsWith("?") ? query : `?${query}`;
}

/**
 * Computes lowercase hex SHA-256 of the exact request body bytes.
 * Returns `""` when the body is empty (never `sha256("")`).
 */
export function sha256BodyHash(body?: string | Uint8Array): string {
  if (body === undefined) {
    return "";
  }
  if (typeof body === "string") {
    if (body.length === 0) {
      return "";
    }
    return createHash("sha256").update(body, "utf8").digest("hex");
  }
  if (body.byteLength === 0) {
    return "";
  }
  return createHash("sha256").update(body).digest("hex");
}

function normalizeTimestamp(timestamp: string | number): string {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new PaymosConfigurationError(
        "Request timestamp must be a non-negative integer Unix timestamp.",
      );
    }
    return String(timestamp);
  }
  if (typeof timestamp !== "string" || !/^(?:0|[1-9]\d*)$/.test(timestamp)) {
    throw new PaymosConfigurationError(
      "Request timestamp must be a canonical non-negative integer string.",
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new PaymosConfigurationError(
      "Request timestamp must be a safe integer Unix timestamp.",
    );
  }
  return timestamp;
}

function assertValidMethodAndPath(method: string, path: string): void {
  if (
    typeof method !== "string" ||
    method.length === 0 ||
    CONTROL_CHARS_RE.test(method) ||
    !/^[A-Za-z]+$/.test(method)
  ) {
    throw new PaymosConfigurationError(
      "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
    );
  }
  if (
    typeof path !== "string" ||
    !path.startsWith("/") ||
    CONTROL_CHARS_RE.test(path) ||
    /[?#\s]/.test(path)
  ) {
    throw new PaymosConfigurationError(
      "Request path must start with '/' and must not contain '?', '#', whitespace, or control characters.",
    );
  }
}

/**
 * Builds the canonical Paymos string-to-sign:
 * `"{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}"`.
 */
export function buildStringToSign(
  timestamp: string | number,
  method: string,
  path: string,
  query = "",
  body?: string | Uint8Array,
): string {
  assertValidMethodAndPath(method, path);
  const normalizedTs = normalizeTimestamp(timestamp);
  const normalizedQuery = normalizeRawQueryString(query);
  const bodyHash = sha256BodyHash(body);
  return `${normalizedTs}\n${method.toUpperCase()}\n${path}\n${normalizedQuery}\n${bodyHash}`;
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * `Authorization: HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, stringToSign))}`
 * paired with `X-Request-Timestamp: {timestamp}`.
 */
export function signRequestHeaders(input: SignRequestInput): SignedRequestHeaders {
  if (typeof input.apiKey !== "string" || !PRINTABLE_ASCII_API_KEY_RE.test(input.apiKey)) {
    throw new PaymosConfigurationError(
      "apiKey must be a non-empty printable ASCII string without whitespace, control characters, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== "string" ||
    input.apiSecret.length === 0 ||
    input.apiSecret !== input.apiSecret.trim() ||
    !PRINTABLE_ASCII_SECRET_RE.test(input.apiSecret)
  ) {
    throw new PaymosConfigurationError(
      "apiSecret must be a non-empty printable ASCII string without leading or trailing whitespace.",
    );
  }
  if (SK_PREFIX_RE.test(input.apiSecret) && !VALID_SK_SECRET_RE.test(input.apiSecret)) {
    throw new PaymosConfigurationError(
      "apiSecret starting with 'sk_' must use 'sk_test_*' or 'sk_live_*' with a non-empty suffix.",
    );
  }
  assertValidMethodAndPath(input.method, input.path);

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query =
    typeof input.query === "string" || input.query === undefined
      ? normalizeRawQueryString(input.query)
      : buildCanonicalQuery(input.query);
  const bodyHash = sha256BodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`;
  const signature = createHmac("sha256", input.apiSecret)
    .update(stringToSign, "utf8")
    .digest("base64");
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}
