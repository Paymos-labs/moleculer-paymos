import type { IncomingMessage, ServerResponse } from "node:http";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_TIMER_DELAY_MS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./constants.js";
import {
  PaymosConfigurationError,
  PaymosWebhookPayloadError,
  toAsciiLowerCase,
} from "./errors.js";
import type { PaymosMoleculerEmitMode, ProcessWebhookResult } from "./mixin.js";
import { PaymosMoleculerError } from "./moleculer-errors.js";
import type { PaymosWebhookEvent } from "./types.js";
import {
  InMemoryWebhookDedupStore,
  buildWebhookProblemDetails,
  hasDuplicateRawHeader,
  isWebhookEventEnvironmentValid,
  normalizeWebhookSecrets,
  parsePaymosWebhookPayload,
  parsePaymosWebhookSignatureHeader,
  resolveWebhookEnvironmentParity,
  verifyPaymosWebhook,
  type PaymosWebhookDedupStartResult,
  type PaymosWebhookDedupStore,
  type PaymosWebhookProblemCode,
  type PaymosWebhookSecretInput,
  type PaymosWebhookVerificationMetadata,
} from "./webhooks.js";

const DEFAULT_BODY_READ_TIMEOUT_MS = 15_000;
const INVALID_ROUTE_PATH_RE = /[?#\s\u0000-\u001f\u007f]/;
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const EVENT_PREFIX_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;

export interface MoleculerBrokerLike {
  call<T = unknown>(
    actionName: string,
    params?: unknown,
    opts?: { readonly meta?: Record<string, unknown> | undefined },
  ): Promise<T>;
  emit(eventName: string, payload?: unknown): Promise<void> | void;
  broadcast(eventName: string, payload?: unknown): Promise<void> | void;
}

export interface MoleculerWebPaymosWebhookContext {
  readonly req: IncomingMessage;
  readonly rawBody: string;
  readonly rawBytes: Buffer;
  readonly verification: PaymosWebhookVerificationMetadata;
}

export type PaymosWebhookSecretResolver =
  | PaymosWebhookSecretInput
  | ((req: IncomingMessage) => PaymosWebhookSecretInput | Promise<PaymosWebhookSecretInput>);

export interface MoleculerWebPaymosRouteOptions<TData = Record<string, unknown>> {
  /** Route path mounted in `moleculer-web` (defaults to `"/webhooks/paymos"`). */
  readonly path?: string | undefined;
  /**
   * Paymos webhook signing secret (`whsec_*`), rotated array of up to 8 secrets, or async resolver.
   * Required for direct route verification (omit only when forwarding to `serviceAction`).
   * If missing during direct verification, runs identical syntax/replay/body/dummy-HMAC checks and
   * fails closed with `401 invalid_signature` (zero secret-presence oracle).
   */
  readonly webhookSecret?: PaymosWebhookSecretResolver | undefined;
  /** Optional Paymos API key (`pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`) for webhook environment parity. */
  readonly apiKey?: string | undefined;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  readonly environment?: string | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly toleranceSeconds?: number | undefined;
  /** Header carrying the Paymos signature. Defaults to `"X-Webhook-Signature"`. */
  readonly signatureHeader?: string | undefined;
  /** Maximum raw request body size in bytes before HTTP `413`. Defaults to `1048576` (1 MiB). */
  readonly maxBodyBytes?: number | undefined;
  /** Maximum milliseconds to wait for the raw HTTP request body stream before returning `408`. Defaults to `15000`. */
  readonly bodyReadTimeoutMs?: number | undefined;
  /** Enforce `Content-Type: application/json` (or `application/*+json`), returning `415` otherwise. Defaults to `true`. */
  readonly requireJsonContentType?: boolean | undefined;
  /** Allow future unrecognized webhook event types while still validating the envelope. Defaults to `false`. */
  readonly allowUnknownEventTypes?: boolean | undefined;
  /** Optional deterministic clock returning Unix seconds (or fixed number) for tests. */
  readonly nowSeconds?: number | (() => number) | undefined;
  /**
   * Deduplication store keyed on verified `event.event_id`.
   * Defaults to a bounded `InMemoryWebhookDedupStore`. Pass `false` to disable.
   */
  readonly dedupStore?: PaymosWebhookDedupStore | false | undefined;
  /**
   * Optional Moleculer `ServiceBroker` used to emit domain events or call `serviceAction`.
   * Inside a `moleculer-web` ApiGateway service, `this.broker` is used automatically when omitted.
   */
  readonly broker?: MoleculerBrokerLike | undefined;
  /**
   * Optional Moleculer action name (e.g. `"paymos.processWebhook"`) to delegate raw-body
   * verification & dispatch to a service using `PaymosServiceMixin`.
   */
  readonly serviceAction?: string | undefined;
  /** Optional metadata builder forwarded to `broker.call(serviceAction, ..., { meta })`. */
  readonly buildMeta?: (
    req: IncomingMessage,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
  /**
   * When a broker is available and `serviceAction` is not set, emit verified events to the
   * Moleculer mesh (`true` by default when `broker` is present or running inside `moleculer-web`).
   */
  readonly emitEvents?: boolean | undefined;
  /** Moleculer event dispatch mode (`"emit"` default or `"broadcast"`). */
  readonly emitMode?: PaymosMoleculerEmitMode | undefined;
  /** Event name prefix for emitted webhook events. Defaults to `"paymos.webhook"`. */
  readonly eventPrefix?: string | undefined;
  /** Optional direct callback invoked ONLY after signature, UTF-8/JSON, envelope, and dedup succeed. */
  readonly onEvent?: (
    event: PaymosWebhookEvent<TData>,
    context: MoleculerWebPaymosWebhookContext,
  ) => void | Promise<void>;
  /** Optional server-side observability hook; never affects client-safe RFC 9457 responses. */
  readonly onHandlerError?: (error: unknown, event?: PaymosWebhookEvent<TData>) => void;
}

export type MoleculerWebRawHandler = (
  this: { readonly broker?: MoleculerBrokerLike | undefined } | undefined,
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<void>;

export type NodeWebhookRequestHandler = (
  req: IncomingMessage,
  res: ServerResponse,
) => Promise<void>;

export interface MoleculerWebPaymosRoute {
  readonly path: string;
  readonly bodyParsers: {
    readonly json: false;
    readonly urlencoded: false;
  };
  readonly autoAliases: false;
  readonly mappingPolicy: "restrict";
  readonly aliases: {
    readonly "/": MoleculerWebRawHandler;
  };
  /** Standalone Node HTTP handler `(req, res) => Promise<void>` for custom routing or tests. */
  readonly handleRequest: NodeWebhookRequestHandler;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Webhook payload exceeds the maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

class BodyReadTimeoutError extends Error {
  constructor() {
    super("Webhook request body read timed out.");
    this.name = "BodyReadTimeoutError";
  }
}

class StreamReadError extends Error {
  constructor() {
    super("Failed to read webhook request body stream.");
    this.name = "StreamReadError";
  }
}

function sendProblemHttp(
  res: ServerResponse,
  problemCode: PaymosWebhookProblemCode,
  extraHeaders?: Record<string, string>,
  onFinish?: () => void,
): void {
  if (res.writableEnded || res.headersSent) {
    onFinish?.();
    return;
  }
  const spec = buildWebhookProblemDetails(problemCode);
  const body = JSON.stringify(spec);
  res.writeHead(spec.status, {
    "content-type": "application/problem+json; charset=utf-8",
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    "content-length": String(Buffer.byteLength(body, "utf8")),
    ...extraHeaders,
  });
  res.end(body, onFinish);
}

function sendJsonHttp(
  res: ServerResponse,
  status: number,
  payload: Record<string, unknown>,
): void {
  if (res.writableEnded || res.headersSent) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    "content-length": String(Buffer.byteLength(body, "utf8")),
  });
  res.end(body);
}

function isJsonMediaType(contentTypeHeader: string | string[] | undefined): boolean {
  if (typeof contentTypeHeader !== "string" || contentTypeHeader.trim() === "") {
    return false;
  }
  const semi = contentTypeHeader.indexOf(";");
  const mediaType = toAsciiLowerCase(
    (semi === -1 ? contentTypeHeader : contentTypeHeader.slice(0, semi)).trim(),
  );
  if (mediaType === "application/json") {
    return true;
  }
  return STRUCTURED_JSON_MEDIA_TYPE_RE.test(mediaType);
}

function drainStreamQuietly(req: IncomingMessage): void {
  if (req.destroyed || req.readableEnded) return;
  req.on("error", () => undefined);
  req.resume();
}

function destroyStreamQuietly(req: IncomingMessage): void {
  if (req.destroyed) return;
  req.on("error", () => undefined);
  req.destroy();
}

function readIncomingMessageRawBytes(
  req: IncomingMessage,
  maxBodyBytes: number,
  bodyReadTimeoutMs: number,
): Promise<Buffer> {
  // If an upstream gateway preserved a raw Buffer explicitly without mutating, honor size cap.
  const maybeRawBody = (req as unknown as { rawBody?: unknown }).rawBody;
  if (Buffer.isBuffer(maybeRawBody)) {
    if (maybeRawBody.byteLength > maxBodyBytes) {
      return Promise.reject(new PayloadTooLargeError());
    }
    return Promise.resolve(maybeRawBody);
  }

  if (req.destroyed || req.aborted || req.readableEnded) {
    return Promise.reject(new StreamReadError());
  }

  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timeoutHandle);
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
      req.removeListener("close", onClose);
    };

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      // Attach silent error handler after pausing so Node never throws an unhandled 'error'.
      req.on("error", () => undefined);
      req.pause();
      reject(err);
    };

    const timeoutHandle = setTimeout(() => {
      fail(new BodyReadTimeoutError());
    }, bodyReadTimeoutMs);

    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      if (buf.byteLength === 0) return;
      totalBytes += buf.byteLength;
      if (totalBytes > maxBodyBytes) {
        fail(new PayloadTooLargeError());
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, totalBytes));
    };

    const onError = (): void => {
      fail(new StreamReadError());
    };

    const onAborted = (): void => {
      fail(new StreamReadError());
    };

    const onClose = (): void => {
      if (!settled && !req.readableEnded) {
        fail(new StreamReadError());
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

function getHeaderSingleString(
  req: IncomingMessage,
  lowerHeaderName: string,
): string | undefined {
  const value = req.headers[lowerHeaderName];
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return undefined;
  return undefined;
}

function isPaymosMoleculerErrorLike(
  error: unknown,
): error is {
  readonly code?: unknown;
  readonly type?: unknown;
  readonly data?: unknown;
} {
  if (error instanceof PaymosMoleculerError) return true;
  if (!(error instanceof Error)) return false;
  if (error.name === "PaymosMoleculerError") return true;
  const rec = error as unknown as Record<string, unknown>;
  return typeof rec.type === "string" && rec.type.startsWith("PAYMOS_");
}

function mapActionErrorToProblem(error: unknown): {
  readonly code: PaymosWebhookProblemCode;
  readonly extraHeaders?: Record<string, string>;
} {
  if (isPaymosMoleculerErrorLike(error)) {
    const statusCode = typeof error.code === "number" ? error.code : undefined;
    const dataObj =
      error.data !== null && typeof error.data === "object" && !Array.isArray(error.data)
        ? (error.data as Record<string, unknown>)
        : undefined;
    const dataCode = typeof dataObj?.code === "string" ? dataObj.code : "";

    if (statusCode === 413 || dataCode === "payload_too_large") {
      return { code: "payload_too_large", extraHeaders: { connection: "close" } };
    }
    if (statusCode === 408 || dataCode === "request_timeout") {
      return { code: "request_timeout", extraHeaders: { connection: "close" } };
    }
    if (statusCode === 401 && dataCode === "timestamp_skew") {
      return { code: "timestamp_skew" };
    }
    if (statusCode === 401) {
      return { code: "invalid_signature" };
    }
    if (statusCode === 403 && dataCode === "environment_mismatch") {
      return { code: "environment_mismatch" };
    }
    if (statusCode === 400 && dataCode === "invalid_utf8") {
      return { code: "invalid_utf8" };
    }
    if (statusCode === 400 && dataCode === "invalid_json") {
      return { code: "invalid_json" };
    }
    if (statusCode === 400) {
      return { code: "invalid_payload" };
    }
    if (statusCode === 503 && dataCode === "webhook_overloaded") {
      return { code: "webhook_overloaded", extraHeaders: { "retry-after": "5" } };
    }
    if (statusCode === 503) {
      return { code: "event_in_flight", extraHeaders: { "retry-after": "5" } };
    }
  }
  // Never leak dynamic error details from unknown errors or internal service exceptions.
  return { code: "webhook_handler_error" };
}

/**
 * Creates a drop-in `moleculer-web` route definition AND standalone Node HTTP raw-body handler
 * for Paymos webhooks.
 *
 * Security controls:
 * - Disables `moleculer-web` JSON & URL-encoded body parsers (`bodyParsers: { json: false, urlencoded: false }`)
 *   so raw `req` bytes arrive unmodified for `X-Webhook-Signature` HMAC-SHA256 verification.
 * - Enforces HTTP `POST` only (`405 Method Not Allowed`, `Allow: POST`).
 * - Enforces JSON `Content-Type` (`415 Unsupported Media Type`) by default.
 * - Enforces strict `maxBodyBytes` (default `1 MiB`) via BOTH `Content-Length` pre-check and
 *   streaming byte counter (`413 Payload Too Large`).
 * - Rejects duplicate `X-Webhook-Signature` raw headers and unconfigured secrets with identical
 *   generic `401 invalid_signature` (zero secret-presence oracle).
 * - Deduplicates on signed `event.event_id`: `completed` -> `200 { received: true, duplicate: true }`,
 *   `in_flight` / `overloaded` -> `503` with `Retry-After: 5`.
 * - Emits strict **RFC 9457** `application/problem+json; charset=utf-8` on every error with
 *   `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and ZERO `err.message` leaks.
 */
export function createMoleculerWebPaymosRoute<TData = Record<string, unknown>>(
  options: MoleculerWebPaymosRouteOptions<TData>,
): MoleculerWebPaymosRoute {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new PaymosConfigurationError("createMoleculerWebPaymosRoute() options are required.");
  }

  const routePath = options.path ?? "/webhooks/paymos";
  if (
    typeof routePath !== "string" ||
    !routePath.startsWith("/") ||
    INVALID_ROUTE_PATH_RE.test(routePath)
  ) {
    throw new PaymosConfigurationError(
      'Webhook route path must start with "/" and contain no query, hash, whitespace, or control characters.',
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError("maxBodyBytes must be a positive integer.");
  }

  const bodyReadTimeoutMs = options.bodyReadTimeoutMs ?? DEFAULT_BODY_READ_TIMEOUT_MS;
  if (
    !Number.isSafeInteger(bodyReadTimeoutMs) ||
    bodyReadTimeoutMs < 1 ||
    bodyReadTimeoutMs > MAX_TIMER_DELAY_MS
  ) {
    throw new PaymosConfigurationError(
      `bodyReadTimeoutMs must be a positive integer up to ${MAX_TIMER_DELAY_MS}.`,
    );
  }

  const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  let signatureHeaderName: string = PAYMOS_WEBHOOK_SIGNATURE_HEADER;
  if (options.signatureHeader !== undefined) {
    if (
      typeof options.signatureHeader !== "string" ||
      !RFC7230_TOKEN_RE.test(options.signatureHeader)
    ) {
      throw new PaymosConfigurationError(
        "signatureHeader must be a valid RFC 7230 HTTP header token.",
      );
    }
    signatureHeaderName = options.signatureHeader;
  }
  const lowerSignatureHeaderName = toAsciiLowerCase(signatureHeaderName);

  const emitMode = options.emitMode ?? "emit";
  if (emitMode !== "emit" && emitMode !== "broadcast") {
    throw new PaymosConfigurationError('emitMode must be either "emit" or "broadcast".');
  }

  const eventPrefix = options.eventPrefix ?? "paymos.webhook";
  if (typeof eventPrefix !== "string" || !EVENT_PREFIX_RE.test(eventPrefix)) {
    throw new PaymosConfigurationError(
      "eventPrefix must be a non-empty alphanumeric/dot/dash/underscore event namespace.",
    );
  }

  const serviceAction =
    typeof options.serviceAction === "string" && options.serviceAction.trim() !== ""
      ? options.serviceAction.trim()
      : undefined;

  const staticWebhookSecrets =
    typeof options.webhookSecret === "function"
      ? undefined
      : normalizeWebhookSecrets(options.webhookSecret);
  const staticEnvParity = resolveWebhookEnvironmentParity({
    environment: options.environment,
    apiKey: options.apiKey,
    webhookSecrets: staticWebhookSecrets,
  });
  if (!staticEnvParity.ok) {
    throw new PaymosConfigurationError(staticEnvParity.message);
  }

  const requireJsonContentType = options.requireJsonContentType !== false;
  const allowUnknownEventTypes = options.allowUnknownEventTypes === true;
  const emitEvents = options.emitEvents !== false;
  const dedupStore: PaymosWebhookDedupStore | null =
    options.dedupStore === false
      ? null
      : (options.dedupStore ?? new InMemoryWebhookDedupStore());

  const handleRequest: MoleculerWebRawHandler = async function (req, res): Promise<void> {
    try {
      const method = toAsciiLowerCase(req.method ?? "");
      if (method !== "post") {
        drainStreamQuietly(req);
        sendProblemHttp(res, "method_not_allowed", { allow: "POST" });
        return;
      }

      if (requireJsonContentType && !isJsonMediaType(req.headers["content-type"])) {
        drainStreamQuietly(req);
        sendProblemHttp(res, "unsupported_media_type");
        return;
      }

      const declaredLength = req.headers["content-length"];
      if (
        typeof declaredLength === "string" &&
        /^\d+$/.test(declaredLength.trim()) &&
        Number(declaredLength.trim()) > maxBodyBytes
      ) {
        sendProblemHttp(res, "payload_too_large", { connection: "close" }, () => {
          destroyStreamQuietly(req);
        });
        return;
      }

      const duplicateSignatureHeader = hasDuplicateRawHeader(
        req.rawHeaders,
        lowerSignatureHeaderName,
      );
      const signatureHeader = getHeaderSingleString(req, lowerSignatureHeaderName);
      const reqService = (
        req as unknown as { readonly $service?: { readonly broker?: MoleculerBrokerLike | undefined } }
      ).$service;
      const resolvedBroker = options.broker ?? this?.broker ?? reqService?.broker;

      // -----------------------------------------------------------------------
      // Mode B: Delegate exact raw bytes (base64-encoded for cross-node safety)
      //         to a Moleculer service action (e.g. "paymos.processWebhook")
      // -----------------------------------------------------------------------
      if (serviceAction !== undefined) {
        if (!resolvedBroker) {
          drainStreamQuietly(req);
          sendProblemHttp(res, "webhook_handler_error");
          return;
        }

        let rawBytes: Buffer;
        try {
          rawBytes = await readIncomingMessageRawBytes(req, maxBodyBytes, bodyReadTimeoutMs);
        } catch (readErr) {
          if (readErr instanceof PayloadTooLargeError) {
            sendProblemHttp(res, "payload_too_large", { connection: "close" }, () => {
              destroyStreamQuietly(req);
            });
            return;
          }
          if (readErr instanceof BodyReadTimeoutError) {
            sendProblemHttp(res, "request_timeout", { connection: "close" }, () => {
              destroyStreamQuietly(req);
            });
            return;
          }
          sendProblemHttp(res, "invalid_payload");
          return;
        }

        try {
          const meta = options.buildMeta ? await options.buildMeta(req) : undefined;
          const result = await resolvedBroker.call<ProcessWebhookResult>(
            serviceAction,
            {
              rawBodyBase64: rawBytes.toString("base64"),
              signatureHeader,
              duplicateSignatureHeader,
            },
            meta ? { meta } : undefined,
          );
          sendJsonHttp(res, 200, {
            received: true,
            duplicate: result?.duplicate === true,
          });
        } catch (actionErr) {
          try {
            options.onHandlerError?.(actionErr);
          } catch {
            // Ignore observer errors.
          }
          const mapped = mapActionErrorToProblem(actionErr);
          sendProblemHttp(res, mapped.code, mapped.extraHeaders);
        }
        return;
      }

      // -----------------------------------------------------------------------
      // Mode A: Direct raw-body HMAC verification, dedup, onEvent & broker emit
      // -----------------------------------------------------------------------

      // 1. Reject duplicate signature headers, missing/malformed header, and timestamp skew
      //    BEFORE resolving webhookSecret so configured & unconfigured endpoints are identical
      //    (zero deterministic secret-presence oracle).
      if (duplicateSignatureHeader) {
        drainStreamQuietly(req);
        sendProblemHttp(res, "invalid_signature");
        return;
      }

      if (!signatureHeader || signatureHeader.trim() === "") {
        drainStreamQuietly(req);
        sendProblemHttp(res, "invalid_signature");
        return;
      }

      const parsedHeader = parsePaymosWebhookSignatureHeader(signatureHeader);
      if (!parsedHeader) {
        drainStreamQuietly(req);
        sendProblemHttp(res, "invalid_signature");
        return;
      }

      let nowSeconds: number;
      if (typeof options.nowSeconds === "function") {
        try {
          nowSeconds = options.nowSeconds();
        } catch {
          drainStreamQuietly(req);
          sendProblemHttp(res, "invalid_signature");
          return;
        }
      } else {
        nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
      }

      if (!Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
        drainStreamQuietly(req);
        sendProblemHttp(res, "invalid_signature");
        return;
      }

      if (Math.abs(nowSeconds - parsedHeader.timestamp) > toleranceSeconds) {
        drainStreamQuietly(req);
        sendProblemHttp(res, "timestamp_skew");
        return;
      }

      // 2. Read exact raw bytes within streaming maxBodyBytes + bodyReadTimeoutMs bounds.
      let rawBytes: Buffer;
      try {
        rawBytes = await readIncomingMessageRawBytes(req, maxBodyBytes, bodyReadTimeoutMs);
      } catch (readErr) {
        if (readErr instanceof PayloadTooLargeError) {
          sendProblemHttp(res, "payload_too_large", { connection: "close" }, () => {
            destroyStreamQuietly(req);
          });
          return;
        }
        if (readErr instanceof BodyReadTimeoutError) {
          sendProblemHttp(res, "request_timeout", { connection: "close" }, () => {
            destroyStreamQuietly(req);
          });
          return;
        }
        sendProblemHttp(res, "invalid_payload");
        return;
      }

      // 3. Resolve signing secret(s) AFTER header/timestamp/body bounds checks.
      //    Even if unconfigured or resolver throws, verifyPaymosWebhook runs a constant-time
      //    dummy HMAC sweep over the exact body bytes before failing with 401 invalid_signature.
      let resolvedSecret: PaymosWebhookSecretInput;
      try {
        resolvedSecret =
          typeof options.webhookSecret === "function"
            ? await options.webhookSecret(req)
            : options.webhookSecret;
      } catch {
        resolvedSecret = undefined;
      }

      // 4. Verify HMAC-SHA256 over exact raw bytes using constant-time timingSafeEqual.
      const verification = verifyPaymosWebhook({
        secret: resolvedSecret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
      });
      if (!verification.valid) {
        const { reason } = verification;
        if (reason === "timestamp_skew") {
          sendProblemHttp(res, "timestamp_skew");
          return;
        }
        sendProblemHttp(res, "invalid_signature");
        return;
      }

      // 5. Strictly decode UTF-8, parse JSON safely, and validate canonical Paymos envelope.
      let rawBody: string;
      let event: PaymosWebhookEvent<TData>;
      try {
        const parsed = parsePaymosWebhookPayload<TData>(rawBytes, { allowUnknownEventTypes });
        rawBody = parsed.rawBodyText;
        event = parsed.event;
      } catch (parseErr) {
        if (parseErr instanceof PaymosWebhookPayloadError) {
          sendProblemHttp(res, parseErr.reason);
          return;
        }
        sendProblemHttp(res, "invalid_payload");
        return;
      }

      // 5b. Enforce whsec_live_/whsec_test_ prefix parity and strict boolean data.is_test
      //     strictly BEFORE dedup acquisition and handler/broker dispatch.
      const runtimeEnvParity = resolveWebhookEnvironmentParity({
        environment: options.environment,
        apiKey: options.apiKey,
        webhookSecrets: normalizeWebhookSecrets(resolvedSecret),
      });
      if (
        !runtimeEnvParity.ok ||
        (runtimeEnvParity.expectedEnvironment !== null &&
          !isWebhookEventEnvironmentValid(event, runtimeEnvParity.expectedEnvironment))
      ) {
        sendProblemHttp(res, "environment_mismatch");
        return;
      }

      // 6. Fail-closed O(1) deduplication on signed event.event_id.
      let claimed = false;
      if (dedupStore !== null) {
        let startState: PaymosWebhookDedupStartResult;
        try {
          startState = await dedupStore.tryStart(event.event_id);
        } catch (storeErr) {
          try {
            options.onHandlerError?.(storeErr, event);
          } catch {
            // Ignore observer errors.
          }
          sendProblemHttp(res, "webhook_handler_error");
          return;
        }

        if (startState === "completed") {
          sendJsonHttp(res, 200, { received: true, duplicate: true });
          return;
        }
        if (startState === "in_flight") {
          sendProblemHttp(res, "event_in_flight", { "retry-after": "5" });
          return;
        }
        if (startState === "overloaded") {
          sendProblemHttp(res, "webhook_overloaded", { "retry-after": "5" });
          return;
        }
        if (startState !== "acquired") {
          sendProblemHttp(res, "webhook_handler_error");
          return;
        }
        claimed = true;
      }

      // 7. Execute user callback and/or Moleculer domain event emission.
      const context: MoleculerWebPaymosWebhookContext = {
        req,
        rawBody,
        rawBytes,
        verification: {
          timestamp: verification.timestamp,
          matchedSignature: verification.matchedSignature,
          matchedIndex: verification.matchedIndex,
          signatureCount: verification.signatureCount,
          skewSeconds: verification.skewSeconds,
        },
      };

      try {
        if (options.onEvent) {
          await options.onEvent(event, context);
        }
        if (emitEvents && resolvedBroker) {
          const specificEvent = `${eventPrefix}.${event.event_type}`;
          const genericEvent = `${eventPrefix}.received`;
          if (emitMode === "broadcast") {
            await resolvedBroker.broadcast(specificEvent, event);
            await resolvedBroker.broadcast(genericEvent, event);
          } else {
            await resolvedBroker.emit(specificEvent, event);
            await resolvedBroker.emit(genericEvent, event);
          }
        }
      } catch (handlerErr) {
        if (dedupStore !== null && claimed) {
          await Promise.resolve(dedupStore.release(event.event_id)).catch(() => undefined);
        }
        try {
          options.onHandlerError?.(handlerErr, event);
        } catch {
          // Ignore observer errors.
        }
        sendProblemHttp(res, "webhook_handler_error");
        return;
      }

      if (dedupStore !== null && claimed) {
        try {
          await dedupStore.markCompleted(event.event_id);
        } catch (markErr) {
          try {
            options.onHandlerError?.(markErr, event);
          } catch {
            // Ignore observer errors.
          }
        }
      }

      sendJsonHttp(res, 200, { received: true, duplicate: false });
    } catch (unexpectedErr) {
      try {
        options.onHandlerError?.(unexpectedErr);
      } catch {
        // Ignore observer errors.
      }
      sendProblemHttp(res, "webhook_handler_error");
    }
  };

  const standaloneHandler: NodeWebhookRequestHandler = (req, res) =>
    handleRequest.call(undefined, req, res);

  return {
    path: routePath,
    bodyParsers: {
      json: false,
      urlencoded: false,
    },
    autoAliases: false,
    mappingPolicy: "restrict",
    aliases: {
      "/": handleRequest,
    },
    handleRequest: standaloneHandler,
  };
}
