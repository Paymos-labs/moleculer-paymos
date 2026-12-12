export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;
export const PAYMOS_USER_AGENT = "paymos-moleculer/1.0.0" as const;
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;
export const PAYMOS_PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#" as const;

export const DEFAULT_TIMEOUT_MS = 30_000;
export const DEFAULT_MAX_RETRIES = 2;
export const MAX_RETRIES_LIMIT = 10;
export const DEFAULT_BASE_DELAY_MS = 150;
export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;

/**
 * The 4 accepted stablecoins on Paymos.
 * `XAUT` is a gold-backed token and is listed separately in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** The 1 accepted gold-backed token on Paymos. */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/**
 * All 5 accepted crypto assets on Paymos:
 * 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed token (`XAUT`).
 */
export const PAYMOS_CRYPTO_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

/**
 * All 13 mainnet networks supported for deposits (invoices and Payment Channels).
 * Canonical wire codes: `TRC20` (Tron — never `"tron"`), `AVAX` (Avalanche C-Chain), `SOL` (Solana).
 */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "PLASMA",
  "SUI",
] as const;

/**
 * All 11 mainnet networks supported for withdrawals.
 * `NEAR` and `SUI` are deposit-only and are excluded from withdrawal routes.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

/** Networks supported for deposits only (withdrawals are rejected). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

/** Exact 45 ISO-4217 fiat currency codes supported for Paymos invoice pricing. */
export const PAYMOS_FIAT_CURRENCIES = [
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "CAD",
  "AUD",
  "NZD",
  "JPY",
  "PLN",
  "CZK",
  "DKK",
  "SEK",
  "NOK",
  "HUF",
  "RUB",
  "UAH",
  "GEL",
  "CNY",
  "HKD",
  "KRW",
  "INR",
  "IDR",
  "MYR",
  "PHP",
  "THB",
  "VND",
  "PKR",
  "SGD",
  "BRL",
  "MXN",
  "ARS",
  "CLP",
  "TRY",
  "AED",
  "ILS",
  "NGN",
  "ZAR",
  "BDT",
  "BHD",
  "BMD",
  "KWD",
  "LKR",
  "MMK",
  "SAR",
  "TWD",
] as const;

/** All 50 supported invoice pricing currencies (5 crypto assets + 45 fiat currencies). */
export const PAYMOS_CURRENCIES = [
  ...PAYMOS_CRYPTO_ASSETS,
  ...PAYMOS_FIAT_CURRENCIES,
] as const;

/** Canonical Paymos invoice statuses (9). */
export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

/** Canonical Paymos refund statuses (7 — refunds share the withdrawal lifecycle). */
export const PAYMOS_REFUND_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

/** Supported server-calculated invoice refund modes. */
export const PAYMOS_REFUND_MODES = ["full", "overpayment"] as const;

/** Supported sandbox invoice payment simulation stages. */
export const PAYMOS_SIMULATE_INVOICE_STAGES = [
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
] as const;

/** Supported sandbox refund simulation terminal statuses. */
export const PAYMOS_SIMULATE_REFUND_STATUSES = ["completed", "failed", "cancelled"] as const;

/** Payment channel statuses. */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = ["active", "blocked", "provisioning"] as const;

/** Per-network provisioning status on a payment channel. */
export const PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES = ["provisioning", "active"] as const;

/** Payment channel deposit lifecycle statuses. */
export const PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES = [
  "confirming",
  "reorged",
  "confirmed",
] as const;

/** Supported sandbox payment-channel deposit simulation stages. */
export const PAYMOS_SIMULATE_DEPOSIT_STAGES = ["confirming", "reorged", "confirmed"] as const;

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = [
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const;

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = [
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const;

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const;

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = [
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = (typeof PAYMOS_FIAT_CURRENCIES)[number];
export type PaymosCurrency = (typeof PAYMOS_CURRENCIES)[number];
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number];
export type PaymosRefundStatus = (typeof PAYMOS_REFUND_STATUSES)[number];
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosSimulateInvoiceStage = (typeof PAYMOS_SIMULATE_INVOICE_STAGES)[number];
export type PaymosSimulateRefundStatus = (typeof PAYMOS_SIMULATE_REFUND_STATUSES)[number];
export type PaymosPaymentChannelStatus = (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number];
export type PaymosPaymentChannelNetworkStatus =
  (typeof PAYMOS_PAYMENT_CHANNEL_NETWORK_STATUSES)[number];
export type PaymosPaymentChannelDepositStatus =
  (typeof PAYMOS_PAYMENT_CHANNEL_DEPOSIT_STATUSES)[number];
export type PaymosSimulateDepositStage = (typeof PAYMOS_SIMULATE_DEPOSIT_STAGES)[number];
export type PaymosInvoiceWebhookEventType = (typeof PAYMOS_INVOICE_WEBHOOK_EVENTS)[number];
export type PaymosWithdrawalWebhookEventType = (typeof PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS)[number];
export type PaymosPaymentChannelWebhookEventType =
  (typeof PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS)[number];
export type PaymosKnownWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];
export type PaymosWebhookEventType = PaymosKnownWebhookEventType | (string & {});

const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);

// Null-prototype lookup table + Set so Object.prototype keys ("toString", "constructor", "__proto__")
// can never bypass canonical event type validation.
const CANONICAL_WEBHOOK_EVENT_TABLE: Record<string, true> = Object.create(null) as Record<
  string,
  true
>;
export const PAYMOS_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);
for (const eventType of PAYMOS_WEBHOOK_EVENTS) {
  CANONICAL_WEBHOOK_EVENT_TABLE[eventType] = true;
}

export function isPaymosCryptoAsset(value: string): value is PaymosCryptoAsset {
  return CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: string): value is PaymosFiatCurrency {
  return FIAT_CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: string): value is PaymosDepositNetwork {
  return DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: string): value is PaymosWithdrawalNetwork {
  return WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: string): value is PaymosDepositOnlyNetwork {
  return DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosWebhookEventType(value: unknown): value is PaymosKnownWebhookEventType {
  if (typeof value !== "string") return false;
  return CANONICAL_WEBHOOK_EVENT_TABLE[value] === true && PAYMOS_WEBHOOK_EVENT_SET.has(value);
}
