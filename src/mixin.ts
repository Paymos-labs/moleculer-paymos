import type { Context, Service, ServiceSchema } from "moleculer";
import {
  PaymosHttpClient,
  type PaymosClientTransportOptions,
} from "./client.js";
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_REFUND_MODES,
  PAYMOS_SIMULATE_DEPOSIT_STAGES,
  PAYMOS_SIMULATE_INVOICE_STAGES,
  PAYMOS_SIMULATE_REFUND_STATUSES,
} from "./constants.js";
import { PaymosConfigurationError } from "./errors.js";
import {
  PaymosMoleculerError,
  mapErrorToPaymosMoleculerError,
} from "./moleculer-errors.js";
import type {
  ConfirmInvoicePaymentParams,
  CreateInvoiceParams,
  CreatePaymentChannelParams,
  CreateRefundParams,
  CreateWithdrawalParams,
  ListInvoicesParams,
  ListPaymentChannelsParams,
  ListRefundsParams,
  ListWithdrawalsParams,
  PaymosBalance,
  PaymosInvoice,
  PaymosInvoiceListPage,
  PaymosPaymentChannel,
  PaymosPaymentChannelDeposit,
  PaymosPaymentChannelDepositFeedPage,
  PaymosPaymentChannelListPage,
  PaymosRefund,
  PaymosRefundListPage,
  PaymosServerTimeResponse,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
  PaymosWebhookEvent,
  PaymosWithdrawal,
  PaymosWithdrawalListPage,
  ReadPaymentChannelDepositsParams,
  SimulatePaymentChannelDepositParams,
} from "./types.js";
import {
  InMemoryWebhookDedupStore,
  isWebhookEventEnvironmentValid,
  normalizeWebhookSecrets,
  parsePaymosWebhookPayload,
  resolveWebhookEnvironmentParity,
  verifyPaymosWebhook,
  type PaymosWebhookDedupStartResult,
  type PaymosWebhookDedupStore,
  type PaymosWebhookEnvironment,
  type PaymosWebhookSecretInput,
} from "./webhooks.js";

export type PaymosMoleculerOperation =
  | "createInvoice"
  | "getInvoice"
  | "listInvoices"
  | "cancelInvoice"
  | "confirmInvoicePayment"
  | "createPaymentChannel"
  | "getPaymentChannel"
  | "listPaymentChannels"
  | "blockPaymentChannel"
  | "unblockPaymentChannel"
  | "getPaymentChannelDeposit"
  | "readPaymentChannelDeposits"
  | "getBalances"
  | "getServerTime"
  | "createRefund"
  | "getRefund"
  | "listRefunds"
  | "createWithdrawal"
  | "getWithdrawal"
  | "listWithdrawals"
  | "cancelWithdrawal"
  | "simulatePayment"
  | "simulatePaymentChannelDeposit"
  | "simulateRefund"
  | "simulateWithdrawalCompletion"
  | "processWebhook";

export type PaymosMoleculerEmitMode = "emit" | "broadcast";

export type PaymosAuthorizeHook = (
  ctx: Context<any, any>,
  operation: PaymosMoleculerOperation,
) => boolean | Promise<boolean>;

export interface PaymosServiceMixinOptions extends PaymosClientTransportOptions {
  /** Pre-configured Payment `PaymosHttpClient` (configured with `pk_*`). */
  readonly client?: PaymosHttpClient | undefined;
  /** Paymos Payment API key (`pk_test_*` or `pk_live_*`). */
  readonly apiKey?: string | undefined;
  /** Alias for `apiKey` (Paymos Payment API key `pk_test_*` or `pk_live_*`). */
  readonly paymentApiKey?: string | undefined;
  /** Paymos Payment API secret (`sk_test_*` or `sk_live_*`). */
  readonly apiSecret?: string | undefined;
  /** Alias for `apiSecret` (Paymos Payment API secret `sk_test_*` or `sk_live_*`). */
  readonly paymentApiSecret?: string | undefined;
  /** Dedicated isolated Payout `PaymosHttpClient` (configured with `rk_*`). */
  readonly payoutClient?: PaymosHttpClient | undefined;
  /** Dedicated Paymos Payout API key (`rk_test_*` or `rk_live_*`). */
  readonly payoutApiKey?: string | undefined;
  /** Dedicated Paymos Payout API secret (`sk_test_*` or `sk_live_*`). */
  readonly payoutApiSecret?: string | undefined;
  /** Paymos webhook signing secret (`whsec_*`) or rotated array of up to 8 secrets for `processWebhook`. */
  readonly webhookSecret?: PaymosWebhookSecretInput | undefined;
  /** Optional explicit Paymos environment (`"production"`/`"live"` or `"sandbox"`/`"test"`). */
  readonly environment?: string | undefined;
  /** Replay window tolerance in seconds (`0..86400`). Defaults to `300`. */
  readonly webhookToleranceSeconds?: number | undefined;
  /** Maximum webhook body size in bytes before `413`. Defaults to `1048576` (1 MiB). */
  readonly webhookMaxBodyBytes?: number | undefined;
  /**
   * Deduplication store keyed on verified `event.event_id`.
   * Defaults to a bounded `InMemoryWebhookDedupStore`. Pass `false` to disable.
   */
  readonly webhookDedupStore?: PaymosWebhookDedupStore | false | undefined;
  /** Allow future unrecognized webhook event types while still validating the envelope. Defaults to `false`. */
  readonly allowUnknownWebhookEvents?: boolean | undefined;
  /**
   * Moleculer domain event dispatch mode for verified webhooks:
   * - `"emit"` (default): balanced event delivery — processed once per worker group in a cluster.
   * - `"broadcast"`: delivered to every listening service instance in the cluster.
   */
  readonly emitMode?: PaymosMoleculerEmitMode | undefined;
  /** Event name prefix for emitted webhook events. Defaults to `"paymos.webhook"`. */
  readonly eventPrefix?: string | undefined;
  /** Optional deterministic clock returning Unix seconds for webhook verification tests. */
  readonly webhookNowSeconds?: (() => number) | undefined;
  /** Optional callback invoked on verified webhook events before domain event emission. */
  readonly onWebhookEvent?: (
    event: PaymosWebhookEvent,
    ctx: Context<any, any>,
  ) => void | Promise<void>;
  /**
   * Opt-in gate for `cancelInvoice`. Defaults to `false` (fail-closed — action is not mounted).
   */
  readonly allowCancel?: boolean | undefined;
  /**
   * Opt-in gate for refund actions (`createRefund`, `getRefund`, `listRefunds`).
   * Defaults to `false` (fail-closed — actions are not mounted).
   */
  readonly enableRefunds?: boolean | undefined;
  /**
   * Opt-in gate for withdrawal actions (`createWithdrawal`, `getWithdrawal`, `listWithdrawals`,
   * `cancelWithdrawal`). Requires dedicated Payout `rk_*` credentials.
   * Defaults to `false` (fail-closed — actions are not mounted).
   */
  readonly enableWithdrawals?: boolean | undefined;
  /**
   * Opt-in gate for sandbox simulation actions (`simulatePayment`, `simulatePaymentChannelDeposit`,
   * and refund/withdrawal simulations when enabled). Enforces test keys (`pk_test_*` / `rk_test_*`).
   * Defaults to `false` (fail-closed — actions are not mounted).
   */
  readonly enableSandbox?: boolean | undefined;
  /**
   * Mandatory fail-closed RBAC hook for all Merchant API actions (required — throws
   * `PaymosConfigurationError` if omitted whenever Merchant API credentials are configured).
   * MUST explicitly return `true` (strict `=== true`); returning any other value or throwing
   * denies execution with a sanitized `403 PAYMOS_FORBIDDEN` error.
   * Webhook-only services without Merchant API credentials may omit `authorize` for
   * `processWebhook` (which verifies `X-Webhook-Signature`), while still invoking `authorize`
   * if provided; all other actions fail closed with `403 PAYMOS_FORBIDDEN` when omitted.
   */
  readonly authorize?: PaymosAuthorizeHook | undefined;
  /**
   * Optional server-side observability hook called when an action encounters an error,
   * before it is converted into a client-safe `PaymosMoleculerError`.
   */
  readonly onError?: (
    error: unknown,
    info: { readonly operation: PaymosMoleculerOperation; readonly ctx: Context<any, any> },
  ) => void;
}

export interface ProcessWebhookParams {
  readonly rawBody?: string | Buffer | Uint8Array | undefined;
  readonly rawBodyBase64?: string | undefined;
  readonly signatureHeader?: string | undefined;
  readonly duplicateSignatureHeader?: boolean | undefined;
}

export interface ProcessWebhookResult {
  readonly received: true;
  readonly duplicate: boolean;
  readonly eventId: string;
  readonly eventType: string;
  readonly emittedEvents: readonly string[];
}

interface InternalServiceState {
  readonly paymentClient: PaymosHttpClient | null;
  readonly payoutClient: PaymosHttpClient | null;
  readonly publicClient: PaymosHttpClient;
  readonly webhookSecrets: readonly string[] | null;
  readonly expectedWebhookEnvironment: PaymosWebhookEnvironment | null;
  readonly webhookToleranceSeconds: number;
  readonly webhookMaxBodyBytes: number;
  readonly dedupStore: PaymosWebhookDedupStore | null;
  readonly allowUnknownWebhookEvents: boolean;
  readonly emitMode: PaymosMoleculerEmitMode;
  readonly eventPrefix: string;
  readonly webhookNowSeconds: (() => number) | undefined;
  readonly onWebhookEvent:
    | ((event: PaymosWebhookEvent, ctx: Context<any, any>) => void | Promise<void>)
    | undefined;
  readonly allowCancel: boolean;
  readonly enableRefunds: boolean;
  readonly enableWithdrawals: boolean;
  readonly enableSandbox: boolean;
  readonly authorize: PaymosAuthorizeHook | undefined;
  readonly onError:
    | ((
        error: unknown,
        info: { readonly operation: PaymosMoleculerOperation; readonly ctx: Context<any, any> },
      ) => void)
    | undefined;
  readonly secrets: readonly string[];
}

const SERVICE_STATES = new WeakMap<object, InternalServiceState>();

const SECRET_SETTINGS_KEYS = [
  "apiKey",
  "paymentApiKey",
  "paymentKey",
  "apiSecret",
  "paymentApiSecret",
  "payoutApiKey",
  "payoutKey",
  "payoutApiSecret",
  "payoutSecret",
  "webhookSecret",
  "webhookSecrets",
  "client",
  "payoutClient",
] as const;

const SECURE_SETTINGS_PATHS = [
  "paymos",
  ...SECRET_SETTINGS_KEYS.map((key) => `paymos.${key}`),
];

const EVENT_PREFIX_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function scrubPaymosSettingsObject(target: unknown): void {
  if (!target || typeof target !== "object" || Array.isArray(target)) return;
  const record = target as Record<string, unknown>;
  const paymos = record.paymos;
  if (!paymos || typeof paymos !== "object" || Array.isArray(paymos)) return;
  const paymosObj = paymos as Record<string, unknown>;
  for (const key of SECRET_SETTINGS_KEYS) {
    if (Object.prototype.hasOwnProperty.call(paymosObj, key)) {
      delete paymosObj[key];
    }
  }
}

/**
 * Cycle-safe recursive scrubber walking `schema.settings` and nested `schema.mixins`
 * (single mixin or array of mixins) so credentials can never survive inside nested mixins
 * or `originalSchema` even when initialization fails.
 */
function scrubSchemaTree(node: unknown, seen = new WeakSet<object>()): void {
  if (!node || typeof node !== "object") return;
  if (seen.has(node)) return;
  seen.add(node);

  if (Array.isArray(node)) {
    for (const item of node) {
      scrubSchemaTree(item, seen);
    }
    return;
  }

  const record = node as Record<string, unknown>;
  scrubPaymosSettingsObject(record.settings);
  if (record.mixins !== undefined) {
    scrubSchemaTree(record.mixins, seen);
  }
}

function stripUndefinedProps<T extends object>(obj: T): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(obj)) {
    const val = (obj as Record<string, unknown>)[key];
    if (val !== undefined) {
      out[key] = val;
    }
  }
  return out as Partial<T>;
}

function resolveAliasedString(
  primary: unknown,
  alias: unknown,
  primaryName: string,
  aliasName: string,
): string | undefined {
  const hasPrimary = primary !== undefined && primary !== "";
  const hasAlias = alias !== undefined && alias !== "";
  if (hasPrimary && typeof primary !== "string") {
    throw new PaymosConfigurationError(`${primaryName} must be a string.`);
  }
  if (hasAlias && typeof alias !== "string") {
    throw new PaymosConfigurationError(`${aliasName} must be a string.`);
  }
  if (hasPrimary && hasAlias && primary !== alias) {
    throw new PaymosConfigurationError(
      `Conflicting ${primaryName} and ${aliasName} values provided; specify only one.`,
    );
  }
  return hasPrimary ? (primary as string) : hasAlias ? (alias as string) : undefined;
}

function validateCommonOptions(options: PaymosServiceMixinOptions): {
  readonly webhookToleranceSeconds: number;
  readonly webhookMaxBodyBytes: number;
  readonly emitMode: PaymosMoleculerEmitMode;
  readonly eventPrefix: string;
} {
  const webhookToleranceSeconds =
    options.webhookToleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (
    typeof webhookToleranceSeconds !== "number" ||
    !Number.isSafeInteger(webhookToleranceSeconds) ||
    webhookToleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    webhookToleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `webhookToleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const webhookMaxBodyBytes = options.webhookMaxBodyBytes ?? DEFAULT_WEBHOOK_MAX_BODY_BYTES;
  if (
    typeof webhookMaxBodyBytes !== "number" ||
    !Number.isSafeInteger(webhookMaxBodyBytes) ||
    webhookMaxBodyBytes < 1
  ) {
    throw new PaymosConfigurationError("webhookMaxBodyBytes must be a positive integer.");
  }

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

  if (options.authorize !== undefined && typeof options.authorize !== "function") {
    throw new PaymosConfigurationError("authorize must be a function.");
  }

  if (options.onWebhookEvent !== undefined && typeof options.onWebhookEvent !== "function") {
    throw new PaymosConfigurationError("onWebhookEvent must be a function.");
  }

  if (options.onError !== undefined && typeof options.onError !== "function") {
    throw new PaymosConfigurationError("onError must be a function.");
  }

  if (options.webhookSecret !== undefined && options.webhookSecret !== null) {
    if (Array.isArray(options.webhookSecret)) {
      if (normalizeWebhookSecrets(options.webhookSecret) === null) {
        throw new PaymosConfigurationError(
          "webhookSecret array must contain 1 to 8 non-empty strings.",
        );
      }
    } else if (typeof options.webhookSecret !== "string") {
      throw new PaymosConfigurationError(
        "webhookSecret must be a string or an array of 1 to 8 non-empty strings.",
      );
    }
  }

  const staticWebhookSecrets = normalizeWebhookSecrets(options.webhookSecret);
  const staticParity = resolveWebhookEnvironmentParity({
    environment: options.environment,
    apiKey: options.apiKey ?? options.paymentApiKey,
    clientEnvironments: [
      options.client instanceof PaymosHttpClient ? options.client.keyEnvironment : null,
      options.payoutClient instanceof PaymosHttpClient ? options.payoutClient.keyEnvironment : null,
    ],
    webhookSecrets: staticWebhookSecrets,
  });
  if (!staticParity.ok) {
    throw new PaymosConfigurationError(staticParity.message);
  }

  return { webhookToleranceSeconds, webhookMaxBodyBytes, emitMode, eventPrefix };
}

function pickTransportOptions(
  options: PaymosServiceMixinOptions,
): PaymosClientTransportOptions {
  return {
    baseUrl: options.baseUrl,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
    maxRetries: options.maxRetries,
    retry: options.retry,
    userAgent: options.userAgent,
    fetch: options.fetch,
    clock: options.clock,
    sleep: options.sleep,
  };
}

function hasMerchantApiCredentials(options: PaymosServiceMixinOptions): boolean {
  const rec = options as Record<string, unknown>;
  return (
    options.client !== undefined ||
    options.payoutClient !== undefined ||
    options.apiKey !== undefined ||
    options.paymentApiKey !== undefined ||
    rec.paymentKey !== undefined ||
    options.apiSecret !== undefined ||
    options.paymentApiSecret !== undefined ||
    options.payoutApiKey !== undefined ||
    rec.payoutKey !== undefined ||
    options.payoutApiSecret !== undefined ||
    rec.payoutSecret !== undefined
  );
}

function buildInternalState(
  mergedOptions: PaymosServiceMixinOptions,
  gates: {
    readonly allowCancel: boolean;
    readonly enableRefunds: boolean;
    readonly enableWithdrawals: boolean;
    readonly enableSandbox: boolean;
  },
): InternalServiceState {
  const { webhookToleranceSeconds, webhookMaxBodyBytes, emitMode, eventPrefix } =
    validateCommonOptions(mergedOptions);

  const rawOptionsRecord = mergedOptions as Record<string, unknown>;
  const paymentKey = resolveAliasedString(
    mergedOptions.apiKey,
    mergedOptions.paymentApiKey ?? rawOptionsRecord.paymentKey,
    "apiKey",
    "paymentApiKey",
  );
  const paymentSecret = resolveAliasedString(
    mergedOptions.apiSecret,
    mergedOptions.paymentApiSecret,
    "apiSecret",
    "paymentApiSecret",
  );
  const payoutKey = resolveAliasedString(
    mergedOptions.payoutApiKey,
    rawOptionsRecord.payoutKey,
    "payoutApiKey",
    "payoutKey",
  );
  const payoutSecret = resolveAliasedString(
    mergedOptions.payoutApiSecret,
    rawOptionsRecord.payoutSecret,
    "payoutApiSecret",
    "payoutSecret",
  );

  const transport = pickTransportOptions(mergedOptions);
  let paymentClient: PaymosHttpClient | null = null;
  let payoutClient: PaymosHttpClient | null = null;

  if (mergedOptions.client !== undefined) {
    if (!(mergedOptions.client instanceof PaymosHttpClient)) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin client must be an instance of PaymosHttpClient.",
      );
    }
    if (!mergedOptions.client.hasPaymentCredentials) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin client must be configured with Payment API credentials (pk_test_* or pk_live_*).",
      );
    }
    paymentClient = mergedOptions.client;
  } else if (paymentKey !== undefined || paymentSecret !== undefined) {
    paymentClient = new PaymosHttpClient({
      ...transport,
      apiKey: paymentKey,
      apiSecret: paymentSecret,
    });
  }

  if (mergedOptions.payoutClient !== undefined) {
    if (!(mergedOptions.payoutClient instanceof PaymosHttpClient)) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin payoutClient must be an instance of PaymosHttpClient.",
      );
    }
    if (paymentClient !== null && mergedOptions.payoutClient === paymentClient) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin requires a dedicated payoutClient instance separate from the payment client.",
      );
    }
    if (!mergedOptions.payoutClient.hasPayoutCredentials) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin payoutClient must be configured with Payout API credentials (rk_test_* or rk_live_*).",
      );
    }
    payoutClient = mergedOptions.payoutClient;
  } else if (payoutKey !== undefined || payoutSecret !== undefined) {
    payoutClient = new PaymosHttpClient({
      ...transport,
      payoutApiKey: payoutKey,
      payoutApiSecret: payoutSecret,
    });
  }

  if (paymentClient && payoutClient) {
    if (
      paymentClient.keyEnvironment === null ||
      payoutClient.keyEnvironment === null ||
      paymentClient.keyEnvironment !== payoutClient.keyEnvironment
    ) {
      throw new PaymosConfigurationError(
        "Payment and Payout clients must belong to the same environment (both test or both live).",
      );
    }
  }

  if (
    (paymentClient !== null || payoutClient !== null) &&
    typeof mergedOptions.authorize !== "function"
  ) {
    throw new PaymosConfigurationError(
      "PaymosServiceMixin requires an authorize(ctx, operation) callback function when Merchant API credentials are configured (fail-closed).",
    );
  }

  if (gates.enableWithdrawals && payoutClient === null) {
    throw new PaymosConfigurationError(
      "PaymosServiceMixin with enableWithdrawals: true requires dedicated Payout credentials (payoutApiKey + payoutApiSecret with rk_* or payoutClient).",
    );
  }

  if (gates.enableSandbox) {
    const hasAnyClient = paymentClient !== null || payoutClient !== null;
    if (!hasAnyClient) {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin with enableSandbox: true requires test Paymos API credentials (pk_test_* / rk_test_*).",
      );
    }
    if (paymentClient && paymentClient.keyEnvironment !== "test") {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin enableSandbox: true requires a test Payment key (pk_test_*); live keys are prohibited.",
      );
    }
    if (payoutClient && payoutClient.keyEnvironment !== "test") {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin enableSandbox: true requires a test Payout key (rk_test_*); live keys are prohibited.",
      );
    }
  }

  const rawWebhookSecret =
    mergedOptions.webhookSecret ??
    (rawOptionsRecord.webhookSecrets as PaymosWebhookSecretInput | undefined);
  let webhookSecrets: readonly string[] | null = null;
  if (rawWebhookSecret !== undefined && rawWebhookSecret !== null) {
    if (typeof rawWebhookSecret === "string") {
      webhookSecrets = rawWebhookSecret.trim() === "" ? null : [rawWebhookSecret];
    } else if (Array.isArray(rawWebhookSecret)) {
      const normalized = normalizeWebhookSecrets(rawWebhookSecret);
      if (normalized === null) {
        throw new PaymosConfigurationError(
          "webhookSecret array must contain 1 to 8 non-empty strings.",
        );
      }
      webhookSecrets = normalized;
    } else {
      throw new PaymosConfigurationError(
        "webhookSecret must be a string or an array of 1 to 8 non-empty strings.",
      );
    }
  }

  const webhookEnvParity = resolveWebhookEnvironmentParity({
    environment: mergedOptions.environment,
    clientEnvironments: [paymentClient?.keyEnvironment, payoutClient?.keyEnvironment],
    webhookSecrets,
  });
  if (!webhookEnvParity.ok) {
    throw new PaymosConfigurationError(webhookEnvParity.message);
  }

  const publicClient =
    paymentClient ??
    payoutClient ??
    new PaymosHttpClient({
      ...transport,
      allowUnauthenticated: true,
    });

  const dedupStore: PaymosWebhookDedupStore | null =
    mergedOptions.webhookDedupStore === false
      ? null
      : (mergedOptions.webhookDedupStore ?? new InMemoryWebhookDedupStore());

  const secrets: string[] = [];
  if (paymentKey) secrets.push(paymentKey);
  if (paymentSecret) secrets.push(paymentSecret);
  if (payoutKey) secrets.push(payoutKey);
  if (payoutSecret) secrets.push(payoutSecret);
  if (webhookSecrets) {
    for (const s of webhookSecrets) {
      secrets.push(s);
    }
  }

  return {
    paymentClient,
    payoutClient,
    publicClient,
    webhookSecrets,
    expectedWebhookEnvironment: webhookEnvParity.expectedEnvironment,
    webhookToleranceSeconds,
    webhookMaxBodyBytes,
    dedupStore,
    allowUnknownWebhookEvents: mergedOptions.allowUnknownWebhookEvents === true,
    emitMode,
    eventPrefix,
    webhookNowSeconds: mergedOptions.webhookNowSeconds,
    onWebhookEvent: mergedOptions.onWebhookEvent,
    allowCancel: gates.allowCancel,
    enableRefunds: gates.enableRefunds,
    enableWithdrawals: gates.enableWithdrawals,
    enableSandbox: gates.enableSandbox,
    authorize: mergedOptions.authorize,
    onError: mergedOptions.onError,
    secrets,
  };
}

function getServiceState(service: object): InternalServiceState {
  const state = SERVICE_STATES.get(service);
  if (!state) {
    throw new PaymosMoleculerError("Paymos service is not initialized.", {
      code: 500,
      type: "PAYMOS_NOT_INITIALIZED",
      problemCode: "internal_error",
      data: { code: "internal_error" },
    });
  }
  return state;
}

async function enforceAuthorize(
  state: InternalServiceState,
  ctx: Context<any, any>,
  operation: PaymosMoleculerOperation,
): Promise<void> {
  if (!state.authorize) {
    // Webhook-only services authenticate processWebhook via Paymos HMAC-SHA256 X-Webhook-Signature.
    // All other actions fail closed with 403 PAYMOS_FORBIDDEN when authorize is not configured.
    if (operation === "processWebhook") return;
    throw new PaymosMoleculerError("Access denied for this Paymos operation.", {
      code: 403,
      type: "PAYMOS_FORBIDDEN",
      retryable: false,
      problemCode: "forbidden",
      data: { code: "forbidden", operation },
      secrets: state.secrets,
    });
  }
  let allowed: unknown;
  try {
    allowed = await state.authorize(ctx, operation);
  } catch (err) {
    try {
      state.onError?.(err, { operation, ctx });
    } catch {
      // Never allow observer errors to interfere with fail-closed denial.
    }
    throw new PaymosMoleculerError("Access denied for this Paymos operation.", {
      code: 403,
      type: "PAYMOS_FORBIDDEN",
      retryable: false,
      problemCode: "forbidden",
      data: { code: "forbidden", operation },
      secrets: state.secrets,
    });
  }
  if (allowed !== true) {
    throw new PaymosMoleculerError("Access denied for this Paymos operation.", {
      code: 403,
      type: "PAYMOS_FORBIDDEN",
      retryable: false,
      problemCode: "forbidden",
      data: { code: "forbidden", operation },
      secrets: state.secrets,
    });
  }
}

function requirePaymentClient(state: InternalServiceState): PaymosHttpClient {
  if (!state.paymentClient) {
    throw new PaymosMoleculerError("Paymos Payment API credentials are not configured.", {
      code: 500,
      type: "PAYMOS_NOT_CONFIGURED",
      retryable: false,
      problemCode: "not_configured",
      data: { code: "not_configured" },
      secrets: state.secrets,
    });
  }
  return state.paymentClient;
}

function requirePayoutClient(state: InternalServiceState): PaymosHttpClient {
  if (!state.payoutClient) {
    throw new PaymosMoleculerError("Paymos Payout API credentials are not configured.", {
      code: 403,
      type: "PAYMOS_PAYOUT_NOT_CONFIGURED",
      retryable: false,
      problemCode: "payout_not_configured",
      data: { code: "payout_not_configured" },
      secrets: state.secrets,
    });
  }
  return state.payoutClient;
}

async function runAction<T>(
  service: object,
  ctx: Context<any, any>,
  operation: PaymosMoleculerOperation,
  fn: (state: InternalServiceState) => Promise<T>,
): Promise<T> {
  const state = getServiceState(service);
  await enforceAuthorize(state, ctx, operation);
  try {
    return await fn(state);
  } catch (error) {
    try {
      state.onError?.(error, { operation, ctx });
    } catch {
      // Never allow observer errors to interfere with safe Moleculer error mapping.
    }
    throw mapErrorToPaymosMoleculerError(error, state.secrets);
  }
}

type DecodedWebhookBodyResult =
  | { readonly status: "ok"; readonly rawBody: Buffer | string }
  | { readonly status: "too_large" }
  | { readonly status: "invalid" };

function decodeJsonBufferDescriptor(
  candidate: unknown,
  maxBodyBytes: number,
): DecodedWebhookBodyResult {
  if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) {
    return { status: "invalid" };
  }
  const proto = Object.getPrototypeOf(candidate);
  if (proto !== Object.prototype && proto !== null) {
    return { status: "invalid" };
  }
  const keys = Object.keys(candidate as Record<string, unknown>);
  if (keys.length !== 2 || !keys.includes("type") || !keys.includes("data")) {
    return { status: "invalid" };
  }
  const rec = candidate as { type: unknown; data: unknown };
  if (rec.type !== "Buffer" || !Array.isArray(rec.data)) {
    return { status: "invalid" };
  }
  if (rec.data.length > maxBodyBytes) {
    return { status: "too_large" };
  }
  const out = Buffer.allocUnsafe(rec.data.length);
  for (let i = 0; i < rec.data.length; i += 1) {
    const byte = rec.data[i];
    if (typeof byte !== "number" || !Number.isInteger(byte) || byte < 0 || byte > 255) {
      return { status: "invalid" };
    }
    out[i] = byte;
  }
  return { status: "ok", rawBody: out };
}

function decodeWebhookRawBodyParam(
  params: ProcessWebhookParams,
  maxBodyBytes: number,
): DecodedWebhookBodyResult {
  if (params.rawBody !== undefined) {
    if (Buffer.isBuffer(params.rawBody)) {
      return params.rawBody.byteLength > maxBodyBytes
        ? { status: "too_large" }
        : { status: "ok", rawBody: params.rawBody };
    }
    if (params.rawBody instanceof Uint8Array) {
      if (params.rawBody.byteLength > maxBodyBytes) {
        return { status: "too_large" };
      }
      return {
        status: "ok",
        rawBody: Buffer.from(
          params.rawBody.buffer,
          params.rawBody.byteOffset,
          params.rawBody.byteLength,
        ),
      };
    }
    if (typeof params.rawBody === "string") {
      if (
        params.rawBody.length > maxBodyBytes ||
        Buffer.byteLength(params.rawBody, "utf8") > maxBodyBytes
      ) {
        return { status: "too_large" };
      }
      return { status: "ok", rawBody: params.rawBody };
    }
    // Accept strictly validated JSON-serialized Buffer descriptors (Moleculer JSONSerializer cross-node calls),
    // while rejecting arbitrary pre-parsed JSON objects.
    return decodeJsonBufferDescriptor(params.rawBody, maxBodyBytes);
  }

  if (typeof params.rawBodyBase64 === "string") {
    const b64 = params.rawBodyBase64;
    if (b64.length === 0) {
      return { status: "ok", rawBody: Buffer.alloc(0) };
    }
    // Enforce maxBodyBytes BEFORE allocating Buffer.from(b64, "base64") to prevent memory amplification.
    const maxBase64Length = Math.ceil(maxBodyBytes / 3) * 4;
    if (b64.length > maxBase64Length) {
      return { status: "too_large" };
    }
    if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
      return { status: "invalid" };
    }
    const padding = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
    const exactDecodedBytes = (b64.length / 4) * 3 - padding;
    if (exactDecodedBytes > maxBodyBytes) {
      return { status: "too_large" };
    }
    return { status: "ok", rawBody: Buffer.from(b64, "base64") };
  }

  return { status: "invalid" };
}

async function releaseDedupSafely(
  store: PaymosWebhookDedupStore,
  eventId: string,
): Promise<void> {
  try {
    await store.release(eventId);
  } catch {
    // Do not mask the primary error.
  }
}

/**
 * Idiomatic Moleculer v0.14 / v0.15 Service Mixin for the Paymos Merchant API v1 and webhooks.
 *
 * Security-first design:
 * - Credentials live exclusively in closure + private `WeakMap` keyed by service instance,
 *   and `$secureSettings` + lifecycle scrubbing ensure `$node.services`, transporter `INFO`
 *   packets, `service.settings`, and `originalSchema` NEVER expose credentials.
 * - Privileged and destructive actions (`cancelInvoice`, `createRefund`, `createWithdrawal`,
 *   `simulatePayment`) are **disabled by default** and strictly opt-in.
 * - Withdrawals and balances require dedicated Payout (`rk_*`) credentials isolated from
 *   Payment (`pk_*`) credentials.
 * - Sandbox simulations require test keys (`pk_test_*` / `rk_test_*`) and reject live keys.
 * - Mandatory fail-closed `authorize(ctx, operation)` RBAC hook for Merchant API actions
 *   (throws `PaymosConfigurationError` when Merchant API credentials are configured without
 *   `authorize`, and denies non-webhook actions with `403 PAYMOS_FORBIDDEN` if omitted;
 *   webhook-only services may omit `authorize` for `processWebhook`, which verifies
 *   `X-Webhook-Signature`).
 * - `processWebhook` verifies `X-Webhook-Signature` over exact raw bytes with constant-time
 *   `timingSafeEqual`, enforces bounded `O(1)` deduplication (`in_flight` -> retryable `503`),
 *   and emits `paymos.webhook.<event_type>` + `paymos.webhook.received` domain events.
 */
export function PaymosServiceMixin(
  options: PaymosServiceMixinOptions = {},
): Partial<ServiceSchema> {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new PaymosConfigurationError("PaymosServiceMixin options must be an object.");
  }

  // Validate static options eagerly so misconfiguration fails fast even before broker startup.
  validateCommonOptions(options);

  const gates = {
    allowCancel: options.allowCancel === true,
    enableRefunds: options.enableRefunds === true,
    enableWithdrawals: options.enableWithdrawals === true,
    enableSandbox: options.enableSandbox === true,
  };

  // If credentials were already supplied directly in options, require authorize and validate eagerly now.
  const hasDirectCredentials = hasMerchantApiCredentials(options);

  if (hasDirectCredentials) {
    if (typeof options.authorize !== "function") {
      throw new PaymosConfigurationError(
        "PaymosServiceMixin requires an authorize(ctx, operation) callback function when Merchant API credentials are configured (fail-closed).",
      );
    }
    // Dry-run credential & gate validation immediately (throws on live-key + enableSandbox,
    // mismatched key/secret environments, invalid baseUrl, etc.).
    const precheckOptions: PaymosServiceMixinOptions = {
      ...options,
      webhookDedupStore: false,
    };
    const previewHasPayout =
      options.payoutClient !== undefined ||
      options.payoutApiKey !== undefined ||
      (options as Record<string, unknown>).payoutKey !== undefined ||
      options.payoutApiSecret !== undefined ||
      (options as Record<string, unknown>).payoutSecret !== undefined;
    buildInternalState(precheckOptions, {
      ...gates,
      // Allow payout credentials to be supplied via settings.paymos if not passed directly yet.
      enableWithdrawals: gates.enableWithdrawals && previewHasPayout,
    });
  }

  function initializeServiceState(
    serviceInstance: Service,
    rawSettings?: Record<string, unknown>,
    mergedSchema?: unknown,
  ): void {
    const settingsPaymos =
      rawSettings &&
      typeof rawSettings.paymos === "object" &&
      rawSettings.paymos !== null &&
      !Array.isArray(rawSettings.paymos)
        ? (rawSettings.paymos as PaymosServiceMixinOptions)
        : undefined;

    const cleanOptions = stripUndefinedProps(options);
    const mergedOptions: PaymosServiceMixinOptions = settingsPaymos
      ? { ...settingsPaymos, ...cleanOptions }
      : options;

    try {
      if (
        hasMerchantApiCredentials(mergedOptions) &&
        typeof mergedOptions.authorize !== "function"
      ) {
        throw new PaymosConfigurationError(
          "PaymosServiceMixin requires an authorize(ctx, operation) callback function when Merchant API credentials are configured (fail-closed).",
        );
      }
      const state = buildInternalState(mergedOptions, gates);
      SERVICE_STATES.set(serviceInstance, state);
    } finally {
      // ALWAYS scrub credentials across settings, merged schema, nested mixins, and originalSchema
      // even when initialization throws!
      scrubPaymosSettingsObject(rawSettings);
      scrubPaymosSettingsObject((serviceInstance as unknown as Record<string, unknown>).settings);
      scrubSchemaTree(mergedSchema);
      scrubSchemaTree((serviceInstance as unknown as Record<string, unknown>).schema);
      scrubSchemaTree((serviceInstance as unknown as Record<string, unknown>).originalSchema);
    }
  }

  const actions: Record<string, any> = {
    // -------------------------------------------------------------------------
    // Payment API (pk_*) — Invoices
    // -------------------------------------------------------------------------

    createInvoice: {
      params: {
        project_id: { type: "string", empty: false },
        amount: { type: "string", empty: false },
        currency: { type: "string", empty: false },
        external_order_id: { type: "string", empty: false, max: 128 },
        network: { type: "string", optional: true, nullable: true },
        customer_fee_percent: {
          type: "number",
          min: 0,
          max: 100,
          optional: true,
          nullable: true,
        },
        client_id: { type: "string", optional: true, nullable: true },
        products: { type: "array", optional: true, nullable: true, min: 1, max: 50 },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<CreateInvoiceParams & { idempotency_key?: string }>,
      ): Promise<PaymosInvoice> {
        return runAction(this, ctx, "createInvoice", (state) => {
          const client = requirePaymentClient(state);
          const { idempotency_key, ...input } = ctx.params;
          return client.createInvoice(input, { idempotencyKey: idempotency_key });
        });
      },
    },

    getInvoice: {
      params: {
        invoice_id: { type: "string", empty: false },
      },
      handler(this: Service, ctx: Context<{ invoice_id: string }>): Promise<PaymosInvoice> {
        return runAction(this, ctx, "getInvoice", (state) =>
          requirePaymentClient(state).getInvoice(ctx.params.invoice_id),
        );
      },
    },

    listInvoices: {
      params: {
        project_id: { type: "string", empty: false, optional: true },
        status: {
          type: "multi",
          optional: true,
          rules: [
            { type: "string", empty: false },
            { type: "array", empty: false, items: { type: "string", empty: false } },
          ],
        },
        external_order_id: { type: "string", empty: false, optional: true },
        created_from: { type: "number", integer: true, min: 0, optional: true },
        created_to: { type: "number", integer: true, min: 0, optional: true },
        limit: { type: "number", integer: true, min: 1, max: 100, optional: true },
        cursor: { type: "string", empty: false, optional: true },
      },
      handler(this: Service, ctx: Context<ListInvoicesParams>): Promise<PaymosInvoiceListPage> {
        return runAction(this, ctx, "listInvoices", (state) =>
          requirePaymentClient(state).listInvoices(ctx.params ?? {}),
        );
      },
    },

    confirmInvoicePayment: {
      params: {
        invoice_id: { type: "string", empty: false },
        currency: { type: "string", empty: false },
        network: { type: "string", empty: false },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<ConfirmInvoicePaymentParams & { invoice_id: string; idempotency_key?: string }>,
      ): Promise<PaymosInvoice> {
        return runAction(this, ctx, "confirmInvoicePayment", (state) => {
          const { invoice_id, currency, network, idempotency_key } = ctx.params;
          return requirePaymentClient(state).confirmInvoicePayment(
            invoice_id,
            { currency, network },
            { idempotencyKey: idempotency_key },
          );
        });
      },
    },

    // -------------------------------------------------------------------------
    // Payment API (pk_*) — Payment Channels & Deposits
    // -------------------------------------------------------------------------

    createPaymentChannel: {
      params: {
        project_id: { type: "string", empty: false },
        external_id: { type: "string", empty: false },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<CreatePaymentChannelParams & { idempotency_key?: string }>,
      ): Promise<PaymosPaymentChannel> {
        return runAction(this, ctx, "createPaymentChannel", (state) => {
          const { idempotency_key, ...input } = ctx.params;
          return requirePaymentClient(state).createPaymentChannel(input, {
            idempotencyKey: idempotency_key,
          });
        });
      },
    },

    getPaymentChannel: {
      params: {
        payment_channel_id: { type: "string", empty: false },
      },
      handler(
        this: Service,
        ctx: Context<{ payment_channel_id: string }>,
      ): Promise<PaymosPaymentChannel> {
        return runAction(this, ctx, "getPaymentChannel", (state) =>
          requirePaymentClient(state).getPaymentChannel(ctx.params.payment_channel_id),
        );
      },
    },

    listPaymentChannels: {
      params: {
        project_id: { type: "string", empty: false, optional: true },
        external_id: { type: "string", empty: false, optional: true },
        status: {
          type: "multi",
          optional: true,
          rules: [
            { type: "string", empty: false },
            { type: "array", empty: false, items: { type: "string", empty: false } },
          ],
        },
        limit: { type: "number", integer: true, min: 1, max: 100, optional: true },
        cursor: { type: "string", empty: false, optional: true },
      },
      handler(
        this: Service,
        ctx: Context<ListPaymentChannelsParams>,
      ): Promise<PaymosPaymentChannelListPage> {
        return runAction(this, ctx, "listPaymentChannels", (state) =>
          requirePaymentClient(state).listPaymentChannels(ctx.params ?? {}),
        );
      },
    },

    blockPaymentChannel: {
      params: {
        payment_channel_id: { type: "string", empty: false },
      },
      handler(
        this: Service,
        ctx: Context<{ payment_channel_id: string }>,
      ): Promise<PaymosPaymentChannel> {
        return runAction(this, ctx, "blockPaymentChannel", (state) =>
          requirePaymentClient(state).blockPaymentChannel(ctx.params.payment_channel_id),
        );
      },
    },

    unblockPaymentChannel: {
      params: {
        payment_channel_id: { type: "string", empty: false },
      },
      handler(
        this: Service,
        ctx: Context<{ payment_channel_id: string }>,
      ): Promise<PaymosPaymentChannel> {
        return runAction(this, ctx, "unblockPaymentChannel", (state) =>
          requirePaymentClient(state).unblockPaymentChannel(ctx.params.payment_channel_id),
        );
      },
    },

    getPaymentChannelDeposit: {
      params: {
        deposit_id: { type: "string", empty: false },
      },
      handler(
        this: Service,
        ctx: Context<{ deposit_id: string }>,
      ): Promise<PaymosPaymentChannelDeposit> {
        return runAction(this, ctx, "getPaymentChannelDeposit", (state) =>
          requirePaymentClient(state).getPaymentChannelDeposit(ctx.params.deposit_id),
        );
      },
    },

    readPaymentChannelDeposits: {
      params: {
        project_id: { type: "string", empty: false, optional: true },
        payment_channel_id: { type: "string", empty: false, optional: true },
        confirmed_from: { type: "number", integer: true, min: 0, optional: true },
        limit: { type: "number", integer: true, min: 1, max: 100, optional: true },
        cursor: { type: "string", empty: false, optional: true },
      },
      handler(
        this: Service,
        ctx: Context<ReadPaymentChannelDepositsParams>,
      ): Promise<PaymosPaymentChannelDepositFeedPage> {
        return runAction(this, ctx, "readPaymentChannelDeposits", (state) =>
          requirePaymentClient(state).readPaymentChannelDeposits(ctx.params ?? {}),
        );
      },
    },

    // -------------------------------------------------------------------------
    // Balances (Payout rk_*) & System Time (unauthenticated)
    // -------------------------------------------------------------------------

    getBalances: {
      handler(this: Service, ctx: Context): Promise<PaymosBalance[]> {
        return runAction(this, ctx, "getBalances", (state) =>
          requirePayoutClient(state).getBalances(),
        );
      },
    },

    getServerTime: {
      handler(this: Service, ctx: Context): Promise<PaymosServerTimeResponse> {
        return runAction(this, ctx, "getServerTime", (state) => state.publicClient.getTime());
      },
    },

    // -------------------------------------------------------------------------
    // Verified Webhook Processing & Moleculer Domain Event Emission
    // -------------------------------------------------------------------------

    processWebhook: {
      params: {
        rawBody: { type: "any", optional: true },
        rawBodyBase64: { type: "string", optional: true },
        signatureHeader: { type: "string", optional: true },
        duplicateSignatureHeader: { type: "boolean", optional: true },
      },
      handler(
        this: Service,
        ctx: Context<ProcessWebhookParams>,
      ): Promise<ProcessWebhookResult> {
        return runAction(this, ctx, "processWebhook", async (state) => {
          // 1. Reject duplicate X-Webhook-Signature HTTP headers BEFORE checking secret presence.
          if (ctx.params.duplicateSignatureHeader === true) {
            throw new PaymosMoleculerError("Webhook signature verification failed.", {
              code: 401,
              type: "PAYMOS_INVALID_SIGNATURE",
              retryable: false,
              problemCode: "invalid_signature",
              data: { code: "invalid_signature" },
              secrets: state.secrets,
            });
          }

          // 2. Decode rawBody with pre-allocation maxBodyBytes enforcement BEFORE HMAC or JSON parsing.
          const decodedBody = decodeWebhookRawBodyParam(ctx.params ?? {}, state.webhookMaxBodyBytes);
          if (decodedBody.status === "too_large") {
            throw new PaymosMoleculerError("Webhook payload exceeds the maximum allowed size.", {
              code: 413,
              type: "PAYMOS_PAYLOAD_TOO_LARGE",
              retryable: false,
              problemCode: "payload_too_large",
              data: { code: "payload_too_large" },
              secrets: state.secrets,
            });
          }
          if (decodedBody.status === "invalid") {
            throw new PaymosMoleculerError("Invalid webhook payload.", {
              code: 400,
              type: "PAYMOS_INVALID_PAYLOAD",
              retryable: false,
              problemCode: "invalid_payload",
              data: { code: "invalid_payload" },
              secrets: state.secrets,
            });
          }
          const rawBody = decodedBody.rawBody;

          // 3. Verify X-Webhook-Signature (header syntax -> replay window -> constant-time HMAC).
          //    When webhookSecrets is null, verifyPaymosWebhook still validates syntax & timestamp
          //    and runs a constant-time dummy HMAC sweep so zero secret-presence oracle exists.
          let nowSeconds: number | undefined;
          if (typeof state.webhookNowSeconds === "function") {
            try {
              nowSeconds = state.webhookNowSeconds();
            } catch {
              throw new PaymosMoleculerError("Webhook signature verification failed.", {
                code: 401,
                type: "PAYMOS_INVALID_SIGNATURE",
                retryable: false,
                problemCode: "invalid_signature",
                data: { code: "invalid_signature" },
                secrets: state.secrets,
              });
            }
          }

          const verification = verifyPaymosWebhook({
            secret: state.webhookSecrets,
            signatureHeader: ctx.params.signatureHeader,
            rawBody,
            toleranceSeconds: state.webhookToleranceSeconds,
            nowSeconds,
          });
          if (!verification.valid) {
            const { reason } = verification;
            if (reason === "timestamp_skew") {
              throw new PaymosMoleculerError(
                "Webhook timestamp is outside the allowed replay window.",
                {
                  code: 401,
                  type: "PAYMOS_WEBHOOK_TIMESTAMP_EXPIRED",
                  retryable: false,
                  problemCode: "timestamp_skew",
                  data: { code: "timestamp_skew" },
                  secrets: state.secrets,
                },
              );
            }
            throw new PaymosMoleculerError("Webhook signature verification failed.", {
              code: 401,
              type: "PAYMOS_INVALID_SIGNATURE",
              retryable: false,
              problemCode: "invalid_signature",
              data: { code: "invalid_signature" },
              secrets: state.secrets,
            });
          }

          // 5. Decode UTF-8 strictly, parse JSON with prototype-pollution-safe reviver, validate envelope.
          const { event } = parsePaymosWebhookPayload(rawBody, {
            allowUnknownEventTypes: state.allowUnknownWebhookEvents,
          });

          // 5b. Enforce strict boolean data.is_test parity strictly BEFORE dedup acquisition and event emission.
          if (
            state.expectedWebhookEnvironment !== null &&
            !isWebhookEventEnvironmentValid(event, state.expectedWebhookEnvironment)
          ) {
            throw new PaymosMoleculerError(
              "Webhook secret or event environment does not match the configured Paymos environment.",
              {
                code: 403,
                type: "PAYMOS_ENVIRONMENT_MISMATCH",
                retryable: false,
                problemCode: "environment_mismatch",
                data: { code: "environment_mismatch" },
                secrets: state.secrets,
              },
            );
          }

          // 6. Enforce fail-closed O(1) deduplication on verified event.event_id.
          let claimed = false;
          if (state.dedupStore !== null) {
            let startState: PaymosWebhookDedupStartResult;
            try {
              startState = await state.dedupStore.tryStart(event.event_id);
            } catch (storeErr) {
              try {
                state.onError?.(storeErr, { operation: "processWebhook", ctx });
              } catch {
                // Ignore observer errors.
              }
              throw new PaymosMoleculerError("Webhook handler failed.", {
                code: 500,
                type: "PAYMOS_WEBHOOK_HANDLER_ERROR",
                retryable: true,
                problemCode: "webhook_handler_error",
                data: { code: "webhook_handler_error" },
                secrets: state.secrets,
              });
            }

            if (startState === "completed") {
              return {
                received: true,
                duplicate: true,
                eventId: event.event_id,
                eventType: event.event_type,
                emittedEvents: [],
              };
            }

            if (startState === "in_flight") {
              throw new PaymosMoleculerError(
                "Webhook event is already being processed; retry shortly.",
                {
                  code: 503,
                  type: "PAYMOS_WEBHOOK_EVENT_IN_FLIGHT",
                  retryable: true,
                  problemCode: "event_in_flight",
                  data: { code: "event_in_flight", retryAfter: 5 },
                  secrets: state.secrets,
                },
              );
            }

            if (startState === "overloaded") {
              throw new PaymosMoleculerError(
                "Webhook processor is temporarily at capacity; retry shortly.",
                {
                  code: 503,
                  type: "PAYMOS_WEBHOOK_OVERLOADED",
                  retryable: true,
                  problemCode: "webhook_overloaded",
                  data: { code: "webhook_overloaded", retryAfter: 5 },
                  secrets: state.secrets,
                },
              );
            }

            if (startState !== "acquired") {
              throw new PaymosMoleculerError("Webhook handler failed.", {
                code: 500,
                type: "PAYMOS_WEBHOOK_HANDLER_ERROR",
                retryable: true,
                problemCode: "webhook_handler_error",
                data: { code: "webhook_handler_error" },
                secrets: state.secrets,
              });
            }
            claimed = true;
          }

          // 7. Run optional onWebhookEvent callback and emit Moleculer domain events.
          const specificEventName = `${state.eventPrefix}.${event.event_type}`;
          const genericEventName = `${state.eventPrefix}.received`;
          const emittedEvents = [specificEventName, genericEventName] as const;

          try {
            if (state.onWebhookEvent) {
              await state.onWebhookEvent(event, ctx);
            }
            if (state.emitMode === "broadcast") {
              await this.broker.broadcast(specificEventName, event);
              await this.broker.broadcast(genericEventName, event);
            } else {
              await this.broker.emit(specificEventName, event);
              await this.broker.emit(genericEventName, event);
            }
          } catch (handlerErr) {
            if (state.dedupStore !== null && claimed) {
              await releaseDedupSafely(state.dedupStore, event.event_id);
            }
            try {
              state.onError?.(handlerErr, { operation: "processWebhook", ctx });
            } catch {
              // Ignore observer errors.
            }
            throw new PaymosMoleculerError("Webhook handler failed.", {
              code: 500,
              type: "PAYMOS_WEBHOOK_HANDLER_ERROR",
              retryable: true,
              problemCode: "webhook_handler_error",
              data: { code: "webhook_handler_error" },
              secrets: state.secrets,
            });
          }

          // 8. Mark completed after successful dispatch; isolate store errors so successful
          //    delivery is not converted into duplicate side-effect retries.
          if (state.dedupStore !== null && claimed) {
            try {
              await state.dedupStore.markCompleted(event.event_id);
            } catch (markErr) {
              try {
                state.onError?.(markErr, { operation: "processWebhook", ctx });
              } catch {
                // Ignore observer errors.
              }
            }
          }

          return {
            received: true,
            duplicate: false,
            eventId: event.event_id,
            eventType: event.event_type,
            emittedEvents,
          };
        });
      },
    },
  };

  // ---------------------------------------------------------------------------
  // Opt-in Gate: allowCancel
  // ---------------------------------------------------------------------------
  if (gates.allowCancel) {
    actions.cancelInvoice = {
      params: {
        invoice_id: { type: "string", empty: false },
        reason: { type: "string", empty: false, max: 500 },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<{ invoice_id: string; reason: string; idempotency_key?: string }>,
      ): Promise<PaymosInvoice> {
        return runAction(this, ctx, "cancelInvoice", (state) =>
          requirePaymentClient(state).cancelInvoice(ctx.params.invoice_id, ctx.params.reason, {
            idempotencyKey: ctx.params.idempotency_key,
          }),
        );
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Opt-in Gate: enableRefunds (Payment pk_*)
  // ---------------------------------------------------------------------------
  if (gates.enableRefunds) {
    actions.createRefund = {
      params: {
        $$strict: true,
        invoice_id: { type: "string", empty: false },
        mode: { type: "enum", values: [...PAYMOS_REFUND_MODES] },
        external_order_id: { type: "string", empty: false, max: 200 },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<CreateRefundParams & { idempotency_key?: string }>,
      ): Promise<PaymosRefund> {
        return runAction(this, ctx, "createRefund", (state) => {
          const { idempotency_key, ...input } = ctx.params;
          return requirePaymentClient(state).createRefund(input, {
            idempotencyKey: idempotency_key,
          });
        });
      },
    };

    actions.getRefund = {
      params: {
        refund_id: { type: "string", empty: false },
      },
      handler(this: Service, ctx: Context<{ refund_id: string }>): Promise<PaymosRefund> {
        return runAction(this, ctx, "getRefund", (state) =>
          requirePaymentClient(state).getRefund(ctx.params.refund_id),
        );
      },
    };

    actions.listRefunds = {
      params: {
        invoice_id: { type: "string", empty: false, optional: true },
        status: {
          type: "multi",
          optional: true,
          rules: [
            { type: "string", empty: false },
            { type: "array", empty: false, items: { type: "string", empty: false } },
          ],
        },
        created_from: { type: "string", empty: false, optional: true },
        created_to: { type: "string", empty: false, optional: true },
        limit: { type: "number", integer: true, min: 1, max: 100, optional: true },
        cursor: { type: "string", empty: false, optional: true },
      },
      handler(this: Service, ctx: Context<ListRefundsParams>): Promise<PaymosRefundListPage> {
        return runAction(this, ctx, "listRefunds", (state) =>
          requirePaymentClient(state).listRefunds(ctx.params ?? {}),
        );
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Opt-in Gate: enableWithdrawals (Dedicated Payout rk_*)
  // ---------------------------------------------------------------------------
  if (gates.enableWithdrawals) {
    actions.createWithdrawal = {
      params: {
        destination_address: { type: "string", empty: false },
        network: { type: "string", empty: false },
        currency: { type: "string", empty: false },
        amount: { type: "string", empty: false },
        external_order_id: { type: "string", empty: false, max: 200 },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<CreateWithdrawalParams & { idempotency_key?: string }>,
      ): Promise<PaymosWithdrawal> {
        return runAction(this, ctx, "createWithdrawal", (state) => {
          const { idempotency_key, ...input } = ctx.params;
          return requirePayoutClient(state).createWithdrawal(input, {
            idempotencyKey: idempotency_key,
          });
        });
      },
    };

    actions.getWithdrawal = {
      params: {
        withdrawal_id: { type: "string", empty: false },
      },
      handler(this: Service, ctx: Context<{ withdrawal_id: string }>): Promise<PaymosWithdrawal> {
        return runAction(this, ctx, "getWithdrawal", (state) =>
          requirePayoutClient(state).getWithdrawal(ctx.params.withdrawal_id),
        );
      },
    };

    actions.listWithdrawals = {
      params: {
        status: {
          type: "multi",
          optional: true,
          rules: [
            { type: "string", empty: false },
            { type: "array", empty: false, items: { type: "string", empty: false } },
          ],
        },
        external_order_id: { type: "string", empty: false, optional: true },
        created_from: { type: "number", integer: true, min: 0, optional: true },
        created_to: { type: "number", integer: true, min: 0, optional: true },
        limit: { type: "number", integer: true, min: 1, max: 100, optional: true },
        cursor: { type: "string", empty: false, optional: true },
      },
      handler(
        this: Service,
        ctx: Context<ListWithdrawalsParams>,
      ): Promise<PaymosWithdrawalListPage> {
        return runAction(this, ctx, "listWithdrawals", (state) =>
          requirePayoutClient(state).listWithdrawals(ctx.params ?? {}),
        );
      },
    };

    actions.cancelWithdrawal = {
      params: {
        withdrawal_id: { type: "string", empty: false },
        reason: { type: "string", empty: false, max: 500 },
        idempotency_key: { type: "string", optional: true, empty: false, max: 256 },
      },
      handler(
        this: Service,
        ctx: Context<{ withdrawal_id: string; reason: string; idempotency_key?: string }>,
      ): Promise<PaymosWithdrawal> {
        return runAction(this, ctx, "cancelWithdrawal", (state) =>
          requirePayoutClient(state).cancelWithdrawal(
            ctx.params.withdrawal_id,
            ctx.params.reason,
            { idempotencyKey: ctx.params.idempotency_key },
          ),
        );
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Opt-in Gate: enableSandbox (Requires pk_test_* / rk_test_*)
  // ---------------------------------------------------------------------------
  if (gates.enableSandbox) {
    actions.simulatePayment = {
      params: {
        invoice_id: { type: "string", empty: false },
        stage: { type: "enum", values: [...PAYMOS_SIMULATE_INVOICE_STAGES] },
      },
      handler(
        this: Service,
        ctx: Context<{ invoice_id: string; stage: PaymosSimulateInvoiceStage }>,
      ): Promise<PaymosInvoice> {
        return runAction(this, ctx, "simulatePayment", (state) => {
          const client = requirePaymentClient(state);
          if (client.keyEnvironment !== "test") {
            throw new PaymosMoleculerError(
              "Sandbox simulation requires test Paymos API keys (pk_test_*).",
              {
                code: 403,
                type: "PAYMOS_SANDBOX_ONLY",
                retryable: false,
                problemCode: "sandbox_only",
                data: { code: "sandbox_only" },
                secrets: state.secrets,
              },
            );
          }
          return client.simulateInvoicePayment(ctx.params.invoice_id, ctx.params.stage);
        });
      },
    };

    actions.simulatePaymentChannelDeposit = {
      params: {
        payment_channel_id: { type: "string", empty: false },
        amount: { type: "string", empty: false },
        currency: { type: "string", empty: false },
        network: { type: "string", empty: false },
        stage: { type: "enum", values: [...PAYMOS_SIMULATE_DEPOSIT_STAGES], optional: true },
      },
      handler(
        this: Service,
        ctx: Context<SimulatePaymentChannelDepositParams & { payment_channel_id: string }>,
      ): Promise<PaymosPaymentChannelDeposit> {
        return runAction(this, ctx, "simulatePaymentChannelDeposit", (state) => {
          const client = requirePaymentClient(state);
          if (client.keyEnvironment !== "test") {
            throw new PaymosMoleculerError(
              "Sandbox simulation requires test Paymos API keys (pk_test_*).",
              {
                code: 403,
                type: "PAYMOS_SANDBOX_ONLY",
                retryable: false,
                problemCode: "sandbox_only",
                data: { code: "sandbox_only" },
                secrets: state.secrets,
              },
            );
          }
          const { payment_channel_id, ...input } = ctx.params;
          return client.simulatePaymentChannelDeposit(payment_channel_id, input);
        });
      },
    };

    if (gates.enableRefunds) {
      actions.simulateRefund = {
        params: {
          refund_id: { type: "string", empty: false },
          status: { type: "enum", values: [...PAYMOS_SIMULATE_REFUND_STATUSES] },
        },
        handler(
          this: Service,
          ctx: Context<{ refund_id: string; status: PaymosSimulateRefundStatus }>,
        ): Promise<PaymosRefund> {
          return runAction(this, ctx, "simulateRefund", (state) => {
            const client = requirePaymentClient(state);
            if (client.keyEnvironment !== "test") {
              throw new PaymosMoleculerError(
                "Sandbox simulation requires test Paymos API keys (pk_test_*).",
                {
                  code: 403,
                  type: "PAYMOS_SANDBOX_ONLY",
                  retryable: false,
                  problemCode: "sandbox_only",
                  data: { code: "sandbox_only" },
                  secrets: state.secrets,
                },
              );
            }
            return client.simulateRefund(ctx.params.refund_id, ctx.params.status);
          });
        },
      };
    }

    if (gates.enableWithdrawals) {
      actions.simulateWithdrawalCompletion = {
        params: {
          withdrawal_id: { type: "string", empty: false },
        },
        handler(
          this: Service,
          ctx: Context<{ withdrawal_id: string }>,
        ): Promise<PaymosWithdrawal> {
          return runAction(this, ctx, "simulateWithdrawalCompletion", (state) => {
            const client = requirePayoutClient(state);
            if (client.keyEnvironment !== "test") {
              throw new PaymosMoleculerError(
                "Sandbox simulation requires test Paymos Payout keys (rk_test_*).",
                {
                  code: 403,
                  type: "PAYMOS_SANDBOX_ONLY",
                  retryable: false,
                  problemCode: "sandbox_only",
                  data: { code: "sandbox_only" },
                  secrets: state.secrets,
                },
              );
            }
            return client.simulateWithdrawalCompletion(ctx.params.withdrawal_id);
          });
        },
      };
    }
  }

  return {
    settings: {
      $secureSettings: [...SECURE_SETTINGS_PATHS],
    },
    actions,
    merged(this: Service, schema: ServiceSchema): void {
      initializeServiceState(
        this,
        schema.settings as Record<string, unknown> | undefined,
        schema,
      );
    },
    created(this: Service): void {
      if (!SERVICE_STATES.has(this)) {
        initializeServiceState(
          this,
          this.settings as Record<string, unknown> | undefined,
          this.schema,
        );
      } else {
        scrubPaymosSettingsObject(this.settings);
        scrubSchemaTree(this.schema);
        scrubSchemaTree((this as unknown as Record<string, unknown>).originalSchema);
      }
    },
  };
}
