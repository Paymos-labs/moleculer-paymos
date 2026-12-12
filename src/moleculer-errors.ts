import { PAYMOS_PROBLEM_TYPE_BASE } from "./constants.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  redactSecrets,
  redactValue,
} from "./errors.js";

export interface PaymosMoleculerProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code: string;
}

export interface PaymosMoleculerErrorOptions {
  readonly code?: number | undefined;
  readonly type?: string | undefined;
  readonly data?: Record<string, unknown> | undefined;
  readonly retryable?: boolean | undefined;
  readonly problemCode?: string | undefined;
  readonly secrets?: readonly string[] | undefined;
}

const STATUS_TITLES: Readonly<Record<number, string>> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  408: "Request Timeout",
  409: "Conflict",
  410: "Gone",
  413: "Payload Too Large",
  415: "Unsupported Media Type",
  422: "Unprocessable Entity",
  429: "Too Many Requests",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

interface SafeHttpMapping {
  readonly code: number;
  readonly type: string;
  readonly problemCode: string;
  readonly message: string;
  readonly retryable: boolean;
}

const HTTP_STATUS_MAP: Readonly<Record<number, SafeHttpMapping>> = {
  400: {
    code: 400,
    type: "PAYMOS_BAD_REQUEST",
    problemCode: "bad_request",
    message: "Paymos rejected the request parameters.",
    retryable: false,
  },
  401: {
    code: 401,
    type: "PAYMOS_UNAUTHORIZED",
    problemCode: "unauthorized",
    message: "Paymos API authentication failed.",
    retryable: false,
  },
  403: {
    code: 403,
    type: "PAYMOS_FORBIDDEN",
    problemCode: "forbidden",
    message: "Paymos API denied access to this resource.",
    retryable: false,
  },
  404: {
    code: 404,
    type: "PAYMOS_NOT_FOUND",
    problemCode: "not_found",
    message: "Paymos resource was not found.",
    retryable: false,
  },
  409: {
    code: 409,
    type: "PAYMOS_CONFLICT",
    problemCode: "conflict",
    message: "Paymos resource conflict.",
    retryable: false,
  },
  410: {
    code: 410,
    type: "PAYMOS_GONE",
    problemCode: "gone",
    message: "Paymos resource is no longer available.",
    retryable: false,
  },
  429: {
    code: 429,
    type: "PAYMOS_RATE_LIMITED",
    problemCode: "rate_limited",
    message: "Paymos API rate limit exceeded. Retry later.",
    retryable: true,
  },
  503: {
    code: 503,
    type: "PAYMOS_UNAVAILABLE",
    problemCode: "service_unavailable",
    message: "Paymos API is temporarily unavailable.",
    retryable: true,
  },
};

function normalizeDataRecord(
  data: Record<string, unknown> | undefined,
  secrets: readonly string[],
): Record<string, unknown> | undefined {
  if (data === undefined) return undefined;
  const scrubbed = redactValue(data, secrets);
  if (scrubbed !== null && typeof scrubbed === "object" && !Array.isArray(scrubbed)) {
    return scrubbed as Record<string, unknown>;
  }
  return undefined;
}

/**
 * Moleculer-compatible error class (`code`, `type`, `data`, `retryable`, `toProblemDetails()`)
 * recognized natively by Moleculer's `ServiceBroker`, transporter error regenerator, retry
 * middleware, and `moleculer-web` API gateway.
 *
 * Security guarantee: BOTH `message` and `data` are ALWAYS scrubbed by the hardened secret
 * redactor (and stripped of C0/DEL/C1/`U+2028`/`U+2029` control characters) on construction.
 */
export class PaymosMoleculerError extends PaymosError {
  readonly code: number;
  readonly type: string;
  readonly data: Record<string, unknown> | undefined;
  readonly retryable: boolean;
  readonly timestamp: number;
  readonly #problemCode: string;

  constructor(message: string, options: PaymosMoleculerErrorOptions = {}) {
    const secrets = options.secrets ?? [];
    super(message, { secrets });
    const rawCode = options.code ?? 500;
    this.code =
      typeof rawCode === "number" && Number.isInteger(rawCode) && rawCode >= 400 && rawCode <= 599
        ? rawCode
        : 500;
    this.type = redactSecrets(options.type || "PAYMOS_ERROR", secrets);
    this.retryable = options.retryable === true;
    this.data = normalizeDataRecord(options.data, secrets);
    this.timestamp = Date.now();
    this.#problemCode = redactSecrets(
      options.problemCode ||
        (typeof this.data?.code === "string" ? this.data.code : "paymos_error"),
      secrets,
    );
  }

  /**
   * Serializes this error as a strict RFC 9457 Problem Details envelope (`application/problem+json`).
   */
  toProblemDetails(): PaymosMoleculerProblemDetails {
    return {
      type: `${PAYMOS_PROBLEM_TYPE_BASE}${this.#problemCode}`,
      title: STATUS_TITLES[this.code] ?? "Error",
      status: this.code,
      detail: this.message,
      code: this.#problemCode,
    };
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      message: this.message,
      code: this.code,
      type: this.type,
      retryable: this.retryable,
      data: this.data,
    };
  }
}

/**
 * Converts any thrown Paymos or transport error into a sanitized, client-safe `PaymosMoleculerError`.
 *
 * Security guarantee: NEVER forwards raw upstream HTTP response bodies, raw internal exception
 * messages (`err.message`), stack traces, or credentials into the Moleculer error returned across
 * the service mesh.
 */
export function mapErrorToPaymosMoleculerError(
  error: unknown,
  secrets: readonly string[] = [],
): PaymosMoleculerError {
  if (error instanceof PaymosMoleculerError) {
    return error;
  }

  if (error instanceof PaymosApiError) {
    const exact = HTTP_STATUS_MAP[error.status];
    const data: Record<string, unknown> = {
      status: error.status,
    };
    if (error.code) data.code = error.code;
    if (error.traceId) data.traceId = error.traceId;
    if (error.retryAfterSeconds !== null) data.retryAfter = error.retryAfterSeconds;

    if (exact) {
      return new PaymosMoleculerError(exact.message, {
        code: exact.code,
        type: exact.type,
        retryable: exact.retryable,
        problemCode: exact.problemCode,
        data,
        secrets,
      });
    }
    if (error.status >= 500 && error.status <= 599) {
      return new PaymosMoleculerError("Paymos API encountered an upstream error.", {
        code: error.status,
        type: "PAYMOS_UPSTREAM_ERROR",
        retryable: true,
        problemCode: "upstream_error",
        data,
        secrets,
      });
    }
    if (error.status >= 400 && error.status <= 499) {
      return new PaymosMoleculerError("Paymos API rejected the request.", {
        code: error.status,
        type: "PAYMOS_CLIENT_ERROR",
        retryable: false,
        problemCode: "client_error",
        data,
        secrets,
      });
    }
    return new PaymosMoleculerError("Paymos API returned an unexpected status.", {
      code: 502,
      type: "PAYMOS_BAD_GATEWAY",
      retryable: true,
      problemCode: "bad_gateway",
      data,
      secrets,
    });
  }

  if (error instanceof PaymosWebhookSignatureError) {
    if (error.reason === "timestamp_skew") {
      return new PaymosMoleculerError("Webhook timestamp is outside the allowed replay window.", {
        code: 401,
        type: "PAYMOS_WEBHOOK_TIMESTAMP_EXPIRED",
        retryable: false,
        problemCode: "timestamp_skew",
        data: { code: "timestamp_skew" },
        secrets,
      });
    }
    return new PaymosMoleculerError("Webhook signature verification failed.", {
      code: 401,
      type: "PAYMOS_INVALID_SIGNATURE",
      retryable: false,
      problemCode: "invalid_signature",
      data: { code: "invalid_signature" },
      secrets,
    });
  }

  if (error instanceof PaymosWebhookPayloadError) {
    const detail =
      error.reason === "invalid_utf8"
        ? "Webhook body is not valid UTF-8."
        : error.reason === "invalid_json"
          ? "Webhook body is not valid JSON."
          : "Invalid webhook payload.";
    return new PaymosMoleculerError(detail, {
      code: 400,
      type: "PAYMOS_INVALID_PAYLOAD",
      retryable: false,
      problemCode: error.reason,
      data: { code: error.reason },
      secrets,
    });
  }

  if (error instanceof PaymosConfigurationError) {
    return new PaymosMoleculerError("Paymos request or configuration is invalid.", {
      code: 400,
      type: "PAYMOS_INVALID_REQUEST",
      retryable: false,
      problemCode: "invalid_request",
      data: { code: "invalid_request" },
      secrets,
    });
  }

  if (error instanceof PaymosError) {
    const causeName = error.cause instanceof Error ? error.cause.name : "";
    if (causeName === "TimeoutError" || causeName === "AbortError") {
      return new PaymosMoleculerError("Paymos API request timed out.", {
        code: 504,
        type: "PAYMOS_TIMEOUT",
        retryable: true,
        problemCode: "timeout",
        data: { code: "timeout" },
        secrets,
      });
    }
    return new PaymosMoleculerError("Paymos API request failed.", {
      code: 502,
      type: "PAYMOS_UPSTREAM_ERROR",
      retryable: true,
      problemCode: "upstream_error",
      data: { code: "upstream_error" },
      secrets,
    });
  }

  if (error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError")) {
    return new PaymosMoleculerError("Paymos API request timed out.", {
      code: 504,
      type: "PAYMOS_TIMEOUT",
      retryable: true,
      problemCode: "timeout",
      data: { code: "timeout" },
      secrets,
    });
  }

  return new PaymosMoleculerError("Paymos service encountered an internal error.", {
    code: 500,
    type: "PAYMOS_INTERNAL_ERROR",
    retryable: false,
    problemCode: "internal_error",
    data: { code: "internal_error" },
    secrets,
  });
}
