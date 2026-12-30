import { createHmac, timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_PROBLEM_TYPE_BASE,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  isPaymosWebhookEventType,
} from "./constants.js";
import {
  PaymosConfigurationError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  toAsciiLowerCase,
  type PaymosProblemDetails,
  type PaymosWebhookPayloadFailureReason,
  type PaymosWebhookSignatureFailureReason,
} from "./errors.js";
import type { PaymosWebhookEvent } from "./types.js";
import { isWellFormedUtf8String, safeJsonParse } from "./utf8.js";

export {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_PROBLEM_TYPE_BASE,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_EVENT_SET,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  isPaymosWebhookEventType,
  type PaymosProblemDetails,
  type PaymosWebhookPayloadFailureReason,
  type PaymosWebhookSignatureFailureReason,
};

const MAX_WEBHOOK_HEADER_LENGTH = 8_192;
const MAX_WEBHOOK_SIGNATURES = 16;
const MAX_WEBHOOK_SECRETS = 8;
const DUMMY_WEBHOOK_SECRET_SENTINEL = "whsec_paymos_constant_time_unconfigured_sentinel";
const DEFAULT_IN_FLIGHT_TTL_MS = 300_000; // 5 minutes
const DEFAULT_COMPLETED_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_MAX_DEDUP_ENTRIES = 10_000;
const LAZY_PRUNE_BUDGET = 16;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x20-\x7e]/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SAFE_HEADER_KEY_RE = /^[A-Za-z0-9_-]+$/;
const SAFE_WEBHOOK_EVENT_TYPE_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/;
const MAX_WEBHOOK_EVENT_TYPE_LENGTH = 128;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const PROTOTYPE_PROPERTY_NAMES = new Set<string>([
  "__proto__",
  "constructor",
  "prototype",
  ...Object.getOwnPropertyNames(Object.prototype),
]);

export type PaymosWebhookSecretInput = string | readonly string[] | null | undefined;

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface VerifyPaymosWebhookInput {
  /** Single `whsec_*` signing secret or rotated array of up to 8 `whsec_*` secrets. */
  readonly secret: PaymosWebhookSecretInput;
  readonly signatureHeader: string | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
}

/**
 * Normalizes a single webhook secret or array of rotated secrets (`1..8` non-empty strings).
 * Returns `null` (fail-closed) if unconfigured, empty, oversized, or containing any blank/non-string element.
 */
export function normalizeWebhookSecrets(input: PaymosWebhookSecretInput): readonly string[] | null {
  if (typeof input === "string") {
    return input.trim() === "" ? null : [input];
  }
  if (Array.isArray(input)) {
    if (input.length === 0 || input.length > MAX_WEBHOOK_SECRETS) {
      return null;
    }
    const out: string[] = [];
    const seen = new Set<string>();
    for (const item of input) {
      if (typeof item !== "string" || item.trim() === "") {
        return null;
      }
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
    return out.length > 0 ? out : null;
  }
  return null;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export type VerifyPaymosWebhookResult =
  | ({ readonly valid: true } & PaymosWebhookVerificationMetadata)
  | {
      readonly valid: false;
      readonly reason: PaymosWebhookSignatureFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export interface BuildPaymosWebhookSignatureHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly secondarySecret?: string | undefined;
}

export interface ParsePaymosWebhookPayloadOptions {
  /**
   * When `false` (default), enforces that `event_type` is one of the 18 canonical Paymos
   * webhook event types. Set to `true` to accept future event types while still rejecting
   * prototype property names and malformed envelopes.
   */
  readonly allowUnknownEventTypes?: boolean | undefined;
}

export interface ConstructPaymosWebhookEventInput
  extends VerifyPaymosWebhookInput,
    ParsePaymosWebhookPayloadOptions {}

/**
 * Discriminated outcome from `PaymosWebhookDedupStore.tryStart(eventId)`:
 * - `"acquired"`: this caller exclusively owns processing `eventId`
 * - `"completed"`: `eventId` already completed successfully (idempotent `200` duplicate ack)
 * - `"in_flight"`: another concurrent delivery is currently processing `eventId` (retryable `503 Retry-After: 5`)
 * - `"overloaded"`: dedup store is saturated with active in-flight events (retryable `503 Retry-After: 5`)
 */
export type PaymosWebhookDedupStartResult =
  | "acquired"
  | "in_flight"
  | "completed"
  | "overloaded";

export interface PaymosWebhookDedupStore {
  /**
   * Atomically attempts to claim `eventId` for processing.
   * Must distinguish `"acquired"`, `"completed"`, `"in_flight"`, and optional `"overloaded"`.
   */
  tryStart(
    eventId: string,
  ): PaymosWebhookDedupStartResult | Promise<PaymosWebhookDedupStartResult>;
  /** Marks a claimed `eventId` as successfully completed. */
  markCompleted(eventId: string): void | Promise<void>;
  /** Releases an in-flight `eventId` after handler failure so Paymos retries succeed cleanly. */
  release(eventId: string): void | Promise<void>;
}

export interface InMemoryWebhookDedupStoreOptions {
  /** Hard ceiling on total tracked entries (`inFlight + completed`). Defaults to `10000`. */
  readonly maxEntries?: number | undefined;
  /** Time-to-live in milliseconds for completed event IDs. Defaults to `86400000` (24 hours). */
  readonly ttlMs?: number | undefined;
  /** Time-to-live in milliseconds for in-flight locks before stale expiry. Defaults to `300000` (5 minutes). */
  readonly inFlightTtlMs?: number | undefined;
  /**
   * Monotonic clock returning milliseconds. Defaults to `() => performance.now()`,
   * immune to wall-clock NTP adjustments.
   */
  readonly clock?: (() => number) | undefined;
}

/**
 * Race-safe, retry-safe, strictly bounded in-memory webhook deduplication store keyed on
 * verified `event.event_id`.
 *
 * Uses separate insertion/expiry-ordered `Map`s for `#inFlight` and `#completed` so head
 * pruning and capacity eviction are strictly O(1) amortized, uses monotonic `performance.now()`
 * by default so wall-clock jumps cannot prematurely expire or pin locks, and enforces
 * `inFlight.size + completed.size <= maxEntries` (returning `"overloaded"` instead of growing
 * unboundedly under concurrent floods).
 *
 * For multi-node Moleculer clusters, supply a shared Redis/PostgreSQL `PaymosWebhookDedupStore`.
 */
export class InMemoryWebhookDedupStore implements PaymosWebhookDedupStore {
  readonly #inFlight = new Map<string, number>();
  readonly #completed = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;

  constructor(options: InMemoryWebhookDedupStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new PaymosConfigurationError("InMemoryWebhookDedupStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new PaymosConfigurationError("InMemoryWebhookDedupStore clock must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
    this.#ttlMs = options.ttlMs ?? DEFAULT_COMPLETED_TTL_MS;
    this.#inFlightTtlMs = options.inFlightTtlMs ?? DEFAULT_IN_FLIGHT_TTL_MS;
    this.#clock = options.clock ?? (() => performance.now());
    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new PaymosConfigurationError("maxEntries must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new PaymosConfigurationError("ttlMs must be a positive integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new PaymosConfigurationError("inFlightTtlMs must be a positive integer.");
    }
  }

  #pruneMapHead(map: Map<string, number>, nowMs: number, budget: number): void {
    let checked = 0;
    for (const [id, expiresAtMs] of map) {
      if (checked >= budget) break;
      checked += 1;
      if (expiresAtMs <= nowMs) {
        map.delete(id);
      } else {
        // Maps preserve monotonic insertion/expiry order, so we can stop immediately.
        break;
      }
    }
  }

  #evictCompletedToMakeRoom(): void {
    while (
      this.#inFlight.size + this.#completed.size >= this.#maxEntries &&
      this.#completed.size > 0
    ) {
      const oldestKey = this.#completed.keys().next().value;
      if (oldestKey === undefined) break;
      this.#completed.delete(oldestKey);
    }
  }

  tryStart(eventId: string): PaymosWebhookDedupStartResult {
    if (typeof eventId !== "string" || eventId.trim() === "") {
      throw new PaymosConfigurationError("Webhook eventId must be a non-empty string.");
    }
    const nowMs = this.#clock();
    this.#pruneMapHead(this.#inFlight, nowMs, LAZY_PRUNE_BUDGET);
    this.#pruneMapHead(this.#completed, nowMs, LAZY_PRUNE_BUDGET);

    const completedExpiresAt = this.#completed.get(eventId);
    if (completedExpiresAt !== undefined) {
      if (completedExpiresAt > nowMs) {
        return "completed";
      }
      this.#completed.delete(eventId);
    }

    const inFlightExpiresAt = this.#inFlight.get(eventId);
    if (inFlightExpiresAt !== undefined) {
      if (inFlightExpiresAt > nowMs) {
        return "in_flight";
      }
      this.#inFlight.delete(eventId);
    }

    if (this.#inFlight.size + this.#completed.size >= this.#maxEntries) {
      this.#pruneMapHead(this.#inFlight, nowMs, Number.POSITIVE_INFINITY);
      this.#pruneMapHead(this.#completed, nowMs, Number.POSITIVE_INFINITY);
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#completed.size >= this.#maxEntries) {
      return "overloaded";
    }

    this.#inFlight.set(eventId, nowMs + this.#inFlightTtlMs);
    return "acquired";
  }

  markCompleted(eventId: string): void {
    if (typeof eventId !== "string" || eventId.trim() === "") {
      throw new PaymosConfigurationError("Webhook eventId must be a non-empty string.");
    }
    const nowMs = this.#clock();
    this.#inFlight.delete(eventId);
    this.#pruneMapHead(this.#inFlight, nowMs, LAZY_PRUNE_BUDGET);
    this.#pruneMapHead(this.#completed, nowMs, LAZY_PRUNE_BUDGET);
    // Delete before re-inserting so #completed stays monotonically ordered by expiresAtMs.
    this.#completed.delete(eventId);
    if (this.#inFlight.size + this.#completed.size >= this.#maxEntries) {
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#completed.size < this.#maxEntries) {
      this.#completed.set(eventId, nowMs + this.#ttlMs);
    }
  }

  release(eventId: string): void {
    if (typeof eventId !== "string" || eventId.trim() === "") {
      return;
    }
    this.#inFlight.delete(eventId);
  }

  clear(): void {
    this.#inFlight.clear();
    this.#completed.clear();
  }

  get size(): number {
    const nowMs = this.#clock();
    this.#pruneMapHead(this.#inFlight, nowMs, Number.POSITIVE_INFINITY);
    this.#pruneMapHead(this.#completed, nowMs, Number.POSITIVE_INFINITY);
    return this.#inFlight.size + this.#completed.size;
  }

  get inFlightCount(): number {
    this.#pruneMapHead(this.#inFlight, this.#clock(), Number.POSITIVE_INFINITY);
    return this.#inFlight.size;
  }

  get completedCount(): number {
    this.#pruneMapHead(this.#completed, this.#clock(), Number.POSITIVE_INFINITY);
    return this.#completed.size;
  }
}

function toBuffer(rawBody: unknown): Buffer | null {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  return null;
}

/**
 * Checks whether an HTTP `rawHeaders` array contains more than one occurrence of a given
 * header name (case-insensitive ASCII), blocking Node's comma-joining of split `t=`/`v1=` headers.
 */
export function hasDuplicateRawHeader(
  rawHeaders: readonly string[] | undefined,
  lowerHeaderName: string,
): boolean {
  if (!Array.isArray(rawHeaders)) {
    return false;
  }
  const target = toAsciiLowerCase(lowerHeaderName);
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (typeof name === "string" && toAsciiLowerCase(name) === target) {
      count += 1;
      if (count > 1) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`).
 * Fails closed on empty/oversized headers, spaces around `=`, malformed segments,
 * duplicate/leading-zero/non-integer `t=`, non-64-hex `v1=` entries, or missing `v1=`.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_LENGTH ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const trimmedPart = rawPart.trim();
    if (trimmedPart === "") {
      return null;
    }
    const separator = trimmedPart.indexOf("=");
    if (separator < 1) {
      return null;
    }
    // Reject spaces around '=' by not trimming key/value individually.
    const key = trimmedPart.slice(0, separator);
    const value = trimmedPart.slice(separator + 1);
    if (key === "" || value === "" || !SAFE_HEADER_KEY_RE.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !/^\d+$/.test(value) || LEADING_ZERO_DIGITS_RE.test(value)) {
        return null;
      }
      const parsedTimestamp = Number(value);
      if (!Number.isSafeInteger(parsedTimestamp) || parsedTimestamp < 0) {
        return null;
      }
      timestamp = parsedTimestamp;
    } else if (key === "v1") {
      if (!HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a lowercase hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError("Webhook timestamp must be a non-negative integer Unix timestamp.");
  }
  const bodyBuf = toBuffer(rawBody);
  if (bodyBuf === null) {
    throw new TypeError("Webhook rawBody must be a string or Uint8Array.");
  }
  return createHmac("sha256", secret)
    .update(`${timestamp}.`, "utf8")
    .update(bodyBuf)
    .digest("hex");
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`),
 * optionally including a secondary `v1=` signature to test Paymos 24-hour secret rotation.
 */
export function buildPaymosWebhookSignatureHeader(
  input: BuildPaymosWebhookSignatureHeaderInput,
): string {
  const primary = signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (input.secondarySecret !== undefined && input.secondarySecret.trim() !== "") {
    const secondary = signPaymosWebhookPayload(
      input.secondarySecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Runs a constant-time dummy HMAC-SHA256 + `timingSafeEqual` sweep over candidate `v1=`
 * signatures so unconfigured endpoints exhibit identical control flow and timing parity.
 */
export function performDummyWebhookHmac(
  timestamp: number,
  rawBody: string | Uint8Array,
  candidateSignatures: readonly string[],
): void {
  const bodyBuf = toBuffer(rawBody) ?? Buffer.alloc(0);
  const dummyExpected = createHmac("sha256", DUMMY_WEBHOOK_SECRET_SENTINEL)
    .update(`${timestamp}.`, "utf8")
    .update(bodyBuf)
    .digest();
  for (const candidateHex of candidateSignatures) {
    if (!HEX_64_RE.test(candidateHex)) continue;
    const candidate = Buffer.from(candidateHex, "hex");
    if (candidate.length === dummyExpected.length) {
      timingSafeEqual(candidate, dummyExpected);
    }
  }
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`) fail-closed
 * using constant-time `crypto.timingSafeEqual`. Supports dual-`v1=` header rotation, rotated
 * secret arrays (up to 8 secrets), and a bounded replay window (`0..86400s`, default `300s`).
 *
 * Validation order checks header syntax and replay window BEFORE secret presence, and executes a
 * dummy constant-time HMAC sweep when unconfigured so HTTP callers observe zero secret-presence oracle.
 */
export function verifyPaymosWebhook(input: VerifyPaymosWebhookInput): VerifyPaymosWebhookResult {
  const bodyBuf = toBuffer(input.rawBody);
  if (bodyBuf === null) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a non-negative integer.",
    };
  }

  if (typeof input.signatureHeader !== "string" || input.signatureHeader.trim() === "") {
    return {
      valid: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds the ${toleranceSeconds}s replay window.`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const secrets = normalizeWebhookSecrets(input.secret);
  if (secrets === null) {
    performDummyWebhookHmac(parsed.timestamp, bodyBuf, parsed.signatures);
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  let matchedIndex = -1;
  let matchedSignature = "";

  // Evaluate every configured secret against every candidate in constant time (zero index timing leak).
  for (const secret of secrets) {
    const expected = createHmac("sha256", secret)
      .update(`${parsed.timestamp}.`, "utf8")
      .update(bodyBuf)
      .digest();

    for (let i = 0; i < parsed.signatures.length; i += 1) {
      const candidateHex = parsed.signatures[i]!;
      if (!HEX_64_RE.test(candidateHex)) {
        continue;
      }
      const candidate = Buffer.from(candidateHex, "hex");
      if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
        if (matchedIndex === -1) {
          matchedIndex = i;
          matchedSignature = toAsciiLowerCase(candidateHex);
        }
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedSignature,
      matchedIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Throws `PaymosWebhookSignatureError` if webhook signature verification fails.
 */
export function assertPaymosWebhookSignature(
  input: VerifyPaymosWebhookInput,
): Extract<VerifyPaymosWebhookResult, { valid: true }> {
  const result = verifyPaymosWebhook(input);
  if (!result.valid) {
    const normalized = normalizeWebhookSecrets(input.secret) ?? [];
    throw new PaymosWebhookSignatureError(result.reason, result.message, {
      secrets: normalized,
    });
  }
  return result;
}

/**
 * Strictly decodes UTF-8, parses JSON via prototype-pollution-safe reviver, and validates
 * the canonical Paymos webhook event envelope.
 */
export function parsePaymosWebhookPayload<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options: ParsePaymosWebhookPayloadOptions = {},
): { readonly rawBodyText: string; readonly event: PaymosWebhookEvent<TData> } {
  let rawBodyText: string;
  if (typeof rawBody === "string") {
    if (rawBody.length === 0) {
      throw new PaymosWebhookPayloadError("invalid_payload", "Webhook payload cannot be empty.");
    }
    if (!isWellFormedUtf8String(rawBody)) {
      throw new PaymosWebhookPayloadError(
        "invalid_utf8",
        "Webhook body contains invalid UTF-8 (unpaired surrogate code units).",
      );
    }
    rawBodyText = rawBody;
  } else if (rawBody instanceof Uint8Array) {
    if (rawBody.byteLength === 0) {
      throw new PaymosWebhookPayloadError("invalid_payload", "Webhook payload cannot be empty.");
    }
    try {
      rawBodyText = strictUtf8Decoder.decode(rawBody);
    } catch {
      throw new PaymosWebhookPayloadError("invalid_utf8", "Webhook body is not valid UTF-8.");
    }
  } else {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      "Webhook rawBody must be a string, Buffer, or Uint8Array.",
    );
  }

  let parsed: unknown;
  try {
    const jsonText = rawBodyText.startsWith("\uFEFF") ? rawBodyText.slice(1) : rawBodyText;
    parsed = safeJsonParse(jsonText);
  } catch {
    throw new PaymosWebhookPayloadError("invalid_json", "Webhook body is not valid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      "Webhook payload must be a JSON object.",
    );
  }

  const obj = parsed as Record<string, unknown>;
  const hasOwn = (key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key);

  if (
    !hasOwn("event_id") ||
    typeof obj.event_id !== "string" ||
    obj.event_id.trim() === "" ||
    CONTROL_CHAR_RE.test(obj.event_id)
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "event_id" must be a non-empty string.',
    );
  }

  if (
    !hasOwn("event_type") ||
    typeof obj.event_type !== "string" ||
    obj.event_type.trim() === "" ||
    CONTROL_CHAR_RE.test(obj.event_type) ||
    PROTOTYPE_PROPERTY_NAMES.has(obj.event_type)
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "event_type" is missing or invalid.',
    );
  }

  if (options.allowUnknownEventTypes !== true) {
    if (!isPaymosWebhookEventType(obj.event_type)) {
      throw new PaymosWebhookPayloadError(
        "invalid_payload",
        'Webhook envelope field "event_type" is not a recognized Paymos webhook event type.',
      );
    }
  } else if (
    obj.event_type.length > MAX_WEBHOOK_EVENT_TYPE_LENGTH ||
    !SAFE_WEBHOOK_EVENT_TYPE_RE.test(obj.event_type)
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "event_type" must use lowercase dot-separated identifier segments without wildcards.',
    );
  }

  if (
    !hasOwn("version") ||
    typeof obj.version !== "number" ||
    !Number.isSafeInteger(obj.version) ||
    obj.version < 1
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "version" must be an integer >= 1.',
    );
  }

  if (
    !hasOwn("occurred_at") ||
    typeof obj.occurred_at !== "number" ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "occurred_at" must be a non-negative integer.',
    );
  }

  if (
    !hasOwn("data") ||
    obj.data === null ||
    typeof obj.data !== "object" ||
    Array.isArray(obj.data)
  ) {
    throw new PaymosWebhookPayloadError(
      "invalid_payload",
      'Webhook envelope field "data" must be a JSON object.',
    );
  }

  return { rawBodyText, event: parsed as PaymosWebhookEvent<TData> };
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over the exact raw bytes FIRST,
 * then strictly decodes UTF-8, parses JSON safely, and validates the Paymos webhook envelope.
 */
export function constructPaymosWebhookEvent<TData = Record<string, unknown>>(
  input: ConstructPaymosWebhookEventInput,
): PaymosWebhookEvent<TData> {
  assertPaymosWebhookSignature(input);
  return parsePaymosWebhookPayload<TData>(input.rawBody, {
    allowUnknownEventTypes: input.allowUnknownEventTypes,
  }).event;
}

// ---------------------------------------------------------------------------
// RFC 9457 ProblemDetails helpers for Webhook HTTP Responses
// ---------------------------------------------------------------------------

export type PaymosWebhookProblemCode =
  | "method_not_allowed"
  | "unsupported_media_type"
  | "request_timeout"
  | "invalid_signature"
  | "timestamp_skew"
  | "environment_mismatch"
  | "payload_too_large"
  | "invalid_utf8"
  | "invalid_json"
  | "invalid_payload"
  | "event_in_flight"
  | "webhook_overloaded"
  | "webhook_handler_error";

export type PaymosWebhookProblemStatus = 400 | 401 | 403 | 405 | 408 | 413 | 415 | 500 | 503;

export type PaymosWebhookEnvironment = "live" | "test";

export function classifyWebhookCredentialEnvironment(
  value: unknown,
): PaymosWebhookEnvironment | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (/^(?:pk|rk|sk|whsec)_live_/i.test(trimmed)) {
    return "live";
  }
  if (/^(?:pk|rk|sk|whsec)_test_/i.test(trimmed)) {
    return "test";
  }
  return null;
}

export function parseExplicitWebhookEnvironment(
  rawValue: unknown,
): { readonly present: boolean; readonly value: PaymosWebhookEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null };
  }
  if (typeof rawValue !== "string") {
    return { present: true, value: null };
  }
  const normalized = toAsciiLowerCase(rawValue.trim());
  if (normalized === "") {
    return { present: false, value: null };
  }
  if (normalized === "live" || normalized === "production" || normalized === "prod") {
    return { present: true, value: "live" };
  }
  if (normalized === "test" || normalized === "sandbox") {
    return { present: true, value: "test" };
  }
  return { present: true, value: null };
}

export function resolveWebhookEnvironmentParity(sources: {
  readonly environment?: unknown;
  readonly apiKey?: unknown;
  readonly clientEnvironments?: readonly (PaymosWebhookEnvironment | null | undefined)[];
  readonly webhookSecrets?: readonly string[] | null | undefined;
}):
  | { readonly ok: true; readonly expectedEnvironment: PaymosWebhookEnvironment | null }
  | { readonly ok: false; readonly message: string } {
  const parsedEnv = parseExplicitWebhookEnvironment(sources.environment);
  if (parsedEnv.present && parsedEnv.value === null) {
    return {
      ok: false,
      message: 'Configured Paymos environment must be "production"/"live" or "sandbox"/"test".',
    };
  }

  const detected = new Set<PaymosWebhookEnvironment>();
  if (parsedEnv.value !== null) {
    detected.add(parsedEnv.value);
  }
  const apiKeyEnv = classifyWebhookCredentialEnvironment(sources.apiKey);
  if (apiKeyEnv !== null) {
    detected.add(apiKeyEnv);
  }

  let firstClientEnv: PaymosWebhookEnvironment | null = null;
  if (sources.clientEnvironments) {
    for (const env of sources.clientEnvironments) {
      if (env === "live" || env === "test") {
        if (firstClientEnv === null) {
          firstClientEnv = env;
        }
        detected.add(env);
      }
    }
  }

  let firstSecretEnv: PaymosWebhookEnvironment | null = null;
  if (sources.webhookSecrets) {
    for (const secret of sources.webhookSecrets) {
      const env = classifyWebhookCredentialEnvironment(secret);
      if (env !== null) {
        if (firstSecretEnv === null) {
          firstSecretEnv = env;
        }
        detected.add(env);
      }
    }
  }

  if (detected.has("live") && detected.has("test")) {
    return {
      ok: false,
      message:
        "Paymos webhook signing secret prefix (whsec_live_*/whsec_test_*) conflicts with the configured Paymos API key or environment.",
    };
  }

  return {
    ok: true,
    expectedEnvironment: parsedEnv.value ?? apiKeyEnv ?? firstClientEnv ?? firstSecretEnv ?? null,
  };
}

export function isWebhookEventEnvironmentValid(
  event: PaymosWebhookEvent<unknown>,
  expectedEnvironment: PaymosWebhookEnvironment,
): boolean {
  const eventData =
    event.data !== null && typeof event.data === "object" && !Array.isArray(event.data)
      ? (event.data as Record<string, unknown>)
      : null;
  const expectedIsTest = expectedEnvironment === "test";
  return (
    eventData !== null &&
    Object.prototype.hasOwnProperty.call(eventData, "is_test") &&
    typeof eventData.is_test === "boolean" &&
    eventData.is_test === expectedIsTest
  );
}

export interface PaymosRfc9457Problem {
  readonly type: string;
  readonly title: string;
  readonly status: PaymosWebhookProblemStatus;
  readonly detail: string;
  readonly code: PaymosWebhookProblemCode;
}

export const PAYMOS_WEBHOOK_PROBLEMS: Readonly<
  Record<PaymosWebhookProblemCode, PaymosRfc9457Problem>
> = Object.freeze({
  method_not_allowed: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}method_not_allowed`,
    title: "Method Not Allowed",
    status: 405,
    detail: "Paymos webhook endpoint only accepts POST requests.",
    code: "method_not_allowed",
  }),
  unsupported_media_type: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}unsupported_media_type`,
    title: "Unsupported Media Type",
    status: 415,
    detail: "Paymos webhook endpoint requires Content-Type: application/json.",
    code: "unsupported_media_type",
  }),
  request_timeout: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}request_timeout`,
    title: "Request Timeout",
    status: 408,
    detail: "Webhook request body read timed out.",
    code: "request_timeout",
  }),
  invalid_signature: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}invalid_signature`,
    title: "Unauthorized",
    status: 401,
    detail: "Webhook signature verification failed.",
    code: "invalid_signature",
  }),
  timestamp_skew: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}timestamp_skew`,
    title: "Unauthorized",
    status: 401,
    detail: "Webhook timestamp is outside the allowed replay window.",
    code: "timestamp_skew",
  }),
  environment_mismatch: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}environment_mismatch`,
    title: "Forbidden",
    status: 403,
    detail:
      "Webhook secret or event environment does not match the configured Paymos environment.",
    code: "environment_mismatch",
  }),
  payload_too_large: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}payload_too_large`,
    title: "Payload Too Large",
    status: 413,
    detail: "Webhook payload exceeds the maximum allowed size.",
    code: "payload_too_large",
  }),
  invalid_utf8: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}invalid_utf8`,
    title: "Bad Request",
    status: 400,
    detail: "Webhook body is not valid UTF-8.",
    code: "invalid_utf8",
  }),
  invalid_json: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}invalid_json`,
    title: "Bad Request",
    status: 400,
    detail: "Webhook body is not valid JSON.",
    code: "invalid_json",
  }),
  invalid_payload: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}invalid_payload`,
    title: "Bad Request",
    status: 400,
    detail: "Invalid webhook payload.",
    code: "invalid_payload",
  }),
  event_in_flight: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}event_in_flight`,
    title: "Service Unavailable",
    status: 503,
    detail: "Webhook event is already being processed; retry shortly.",
    code: "event_in_flight",
  }),
  webhook_overloaded: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}webhook_overloaded`,
    title: "Service Unavailable",
    status: 503,
    detail: "Webhook processor is temporarily at capacity; retry shortly.",
    code: "webhook_overloaded",
  }),
  webhook_handler_error: Object.freeze({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}webhook_handler_error`,
    title: "Internal Server Error",
    status: 500,
    detail: "Webhook handler failed.",
    code: "webhook_handler_error",
  }),
});

/**
 * Returns an immutable RFC 9457 Problem Details object for a canonical Paymos webhook failure code.
 * Never embeds dynamic exception details or reveals secret-configuration state.
 */
export function buildWebhookProblemDetails(
  problemCode: PaymosWebhookProblemCode,
): PaymosRfc9457Problem {
  return PAYMOS_WEBHOOK_PROBLEMS[problemCode];
}
