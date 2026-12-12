import type {
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkStatus,
  PaymosPaymentChannelStatus,
  PaymosRefundMode,
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./constants.js";

export type QueryParamValue =
  | string
  | number
  | readonly (string | number)[]
  | null
  | undefined;

export type QueryParamsInput = Record<string, QueryParamValue> | URLSearchParams;

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export interface PaymosInvoiceProduct {
  title: string;
  description?: string | null | undefined;
  quantity: number;
  unit_amount: string;
}

export interface PaymosInvoiceOrder {
  external_id: string;
  client_id?: string | undefined;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork | (string & {}) | undefined;
  products?: PaymosInvoiceProduct[] | undefined;
  [key: string]: unknown;
}

export interface PaymosInvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: "confirming" | "confirmed" | (string & {});
  created_at: number;
  confirmed_at?: number | undefined;
  required_confirmations?: number | undefined;
  estimated_confirmation_at?: number | undefined;
  explorer_url?: string | undefined;
}

export interface PaymosInvoicePayment {
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  chain_id?: number | undefined;
  contract_address?: string | undefined;
  expected: string;
  address?: string | undefined;
  exchange_rate?: string | undefined;
  paid?: string | undefined;
  remaining?: string | undefined;
  fee?: string | undefined;
  net?: string | undefined;
  transfers?: PaymosInvoiceTransfer[] | undefined;
}

export interface PaymosInvoice {
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: PaymosInvoiceOrder;
  payment?: PaymosInvoicePayment | undefined;
  created_at: number;
  updated_at: number;
  expires_at?: number | undefined;
  completed_at?: number | undefined;
  paid_late_at?: number | null | undefined;
  [key: string]: unknown;
}

export interface PaymosInvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string | undefined;
  status: PaymosInvoiceStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork | (string & {}) | undefined;
  created_at: number;
  expires_at?: number | undefined;
  completed_at?: number | undefined;
  paid_late_at?: number | null | undefined;
  [key: string]: unknown;
}

export interface PaymosInvoiceListPage {
  items: PaymosInvoiceListItem[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface CreateInvoiceParams {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: PaymosDepositNetwork | (string & {}) | null | undefined;
  customer_fee_percent?: number | null | undefined;
  client_id?: string | null | undefined;
  products?: readonly PaymosInvoiceProduct[] | null | undefined;
}

export interface ConfirmInvoicePaymentParams {
  currency: string;
  network: PaymosDepositNetwork | (string & {});
}

export interface ListInvoicesParams {
  project_id?: string | undefined;
  status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  external_order_id?: string | undefined;
  created_from?: number | undefined;
  created_to?: number | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface PaymosPaymentChannelToken {
  symbol: string;
  minimum_deposit?: string | null | undefined;
}

export interface PaymosPaymentChannelNetwork {
  network: PaymosDepositNetwork | (string & {});
  status: PaymosPaymentChannelNetworkStatus | (string & {});
  address?: string | undefined;
  tokens: PaymosPaymentChannelToken[];
}

export interface PaymosPaymentChannel {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymosPaymentChannelStatus | (string & {});
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  applied_fee_percent: number;
  customer_fee_percent: number;
  networks: PaymosPaymentChannelNetwork[];
  created_at: number;
  updated_at: number;
  [key: string]: unknown;
}

export interface PaymosPaymentChannelListPage {
  items: PaymosPaymentChannel[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface CreatePaymentChannelParams {
  project_id: string;
  external_id: string;
}

export interface ListPaymentChannelsParams {
  project_id?: string | undefined;
  external_id?: string | undefined;
  status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface SimulatePaymentChannelDepositParams {
  amount: string;
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  stage?: PaymosSimulateDepositStage | undefined;
}

export interface PaymosPaymentChannelDeposit {
  id: string;
  payment_channel_id: string;
  project_id: string;
  payment_channel_external_id: string;
  status: PaymosPaymentChannelDepositStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  chain_id?: number | undefined;
  contract_address?: string | undefined;
  gross: string;
  fee: string;
  net: string;
  applied_fee_percent?: number | undefined;
  customer_fee_percent?: number | undefined;
  tx_hash: string;
  transfer_id?: string | undefined;
  source_address?: string | undefined;
  destination_address: string;
  block_height?: number | undefined;
  first_included_block_timestamp?: number | undefined;
  explorer_url?: string | undefined;
  created_at: number;
  updated_at: number;
  confirmed_at?: number | undefined;
  [key: string]: unknown;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  deposit_id: string;
  reason: string;
}

export interface PaymosPaymentChannelDepositFeedPage {
  items: PaymosPaymentChannelDeposit[];
  next_cursor: string;
  blocked?: PaymosPaymentChannelDepositFeedBlockage | undefined;
  [key: string]: unknown;
}

export interface ReadPaymentChannelDepositsParams {
  project_id?: string | undefined;
  payment_channel_id?: string | undefined;
  confirmed_from?: number | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface CreateRefundParams {
  invoice_id: string;
  mode: PaymosRefundMode;
  external_order_id: string;
}

export interface PaymosRefund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: "refund";
  mode: PaymosRefundMode;
  external_order_id?: string | undefined;
  status: PaymosWithdrawalStatus | (string & {});
  is_final?: boolean | undefined;
  is_test?: boolean | undefined;
  amount: string;
  fee?: string | undefined;
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  destination_address?: string | undefined;
  first_sender: string;
  tx_hash?: string | undefined;
  explorer_url?: string | undefined;
  created_at: number;
  completed_at?: number | undefined;
  failed_at?: number | undefined;
  cancelled_at?: number | undefined;
  [key: string]: unknown;
}

export interface PaymosRefundListPage {
  items: PaymosRefund[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface ListRefundsParams {
  invoice_id?: string | undefined;
  status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  /** Inclusive lower bound, RFC 3339 timestamp string. */
  created_from?: string | undefined;
  /** Exclusive upper bound, RFC 3339 timestamp string. */
  created_to?: string | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface CreateWithdrawalParams {
  destination_address: string;
  /** Canonical Paymos withdrawal network code (e.g. `"TRC20"`, `"ERC20"`, `"TON"`, `"SOL"`). */
  network: PaymosWithdrawalNetwork | (string & {});
  currency: string;
  amount: string;
  external_order_id: string;
}

export interface PaymosWithdrawal {
  withdrawal_id: string;
  external_order_id: string;
  status: PaymosWithdrawalStatus | (string & {});
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string | undefined;
  currency: string;
  network: PaymosWithdrawalNetwork | (string & {});
  destination_address: string;
  tx_hash?: string | undefined;
  explorer_url?: string | undefined;
  created_at: number;
  completed_at?: number | undefined;
  failed_at?: number | undefined;
  cancelled_at?: number | undefined;
  [key: string]: unknown;
}

export type PaymosWithdrawalListItem = Omit<PaymosWithdrawal, "tx_hash" | "explorer_url">;

export interface PaymosWithdrawalListPage {
  items: PaymosWithdrawalListItem[];
  next_cursor: string | null;
  [key: string]: unknown;
}

export interface ListWithdrawalsParams {
  status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  external_order_id?: string | undefined;
  created_from?: number | undefined;
  created_to?: number | undefined;
  limit?: number | undefined;
  cursor?: string | undefined;
}

export interface PaymosBalance {
  currency: string;
  available: string;
  [key: string]: unknown;
}

export interface PaymosServerTimeResponse {
  server_time: number;
  [key: string]: unknown;
}

export type {
  PaymosSimulateDepositStage,
  PaymosSimulateInvoiceStage,
  PaymosSimulateRefundStatus,
};
