# @paymos/moleculer

Official **Moleculer v0.14 / v0.15** service mixin and `moleculer-web` raw-body webhook integration for [Paymos](https://paymos.io) — a custodial crypto payment processor for merchants.

- **5 accepted crypto assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed token (`XAUT`).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI` (11 networks support withdrawals; `NEAR` and `SUI` are deposit-only; Tron is always `"TRC20"`).
- **45 ISO-4217 fiat currencies** for checkout pricing, with a **1.0%** standard incoming processing fee and no Paymos withdrawal markup (only network gas applies).
- **Single API origin:** `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`), API secrets `sk_test_*` / `sk_live_*`, webhook secrets `whsec_*`, and canonical ID prefixes (`inv_`, `wdr_`, `pc_`, `pcd_`, `evt_`, `prj_`, `price_`).
- **Zero runtime dependencies:** Pure Node.js `>=20` stdlib (`node:crypto`, `fetch`, `node:http`), dual ESM + CJS build, `"sideEffects": false`, and peer dependency `moleculer` `^0.14.0 || ^0.15.0`.

## Requirements

- Node.js `>= 20.0.0`
- `moleculer` `^0.14.0 || ^0.15.0`

## Installation

```bash
npm install @paymos/moleculer moleculer
```

## Quick Start: Moleculer Service Mixin

Pass credentials directly to `PaymosServiceMixin(...)` so API keys and secrets live strictly inside closure + private `WeakMap` state and never enter `service.settings`, `$node.services`, or transporter `INFO` packets.

```ts
import { ServiceBroker } from "moleculer";
import { PaymosServiceMixin } from "@paymos/moleculer";

const broker = new ServiceBroker({ nodeID: "payments-node-1" });

broker.createService({
  name: "paymos",
  mixins: [
    PaymosServiceMixin({
      apiKey: process.env.PAYMOS_API_KEY,             // pk_test_* (Sandbox) or pk_live_* (Production)
      apiSecret: process.env.PAYMOS_API_SECRET,       // sk_test_* or sk_live_*
      payoutApiKey: process.env.PAYMOS_PAYOUT_KEY,    // Optional isolated rk_test_* / rk_live_*
      payoutApiSecret: process.env.PAYMOS_PAYOUT_SECRET,
      webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET, // whsec_* or string[] during rotation
      // Opt-in security gates (all false / unmounted by default):
      allowCancel: false,
      enableRefunds: false,
      enableWithdrawals: false,
      enableSandbox: false,
      // Mandatory fail-closed RBAC hook for Merchant API actions (must explicitly return true;
      // throws PaymosConfigurationError if omitted when Merchant API credentials are configured):
      authorize: async (ctx, operation) => {
        if (operation === "processWebhook") return true;
        return Boolean(ctx.meta?.serviceRole === "billing");
      },
      // Cluster-friendly balanced event delivery ("emit" default; "broadcast" for all instances):
      emitMode: "emit",
    }),
  ],
});

// Listen to verified Paymos domain events anywhere in your Moleculer mesh
// (ctx-based event handler signature works identically on both Moleculer v0.14 and v0.15)
broker.createService({
  name: "orders",
  events: {
    "paymos.webhook.invoice.paid"(ctx) {
      const event = ctx.params;
      this.logger.info("Fulfilling paid invoice", {
        eventId: event.event_id,
        invoiceId: event.data.invoice_id,
      });
    },
    "paymos.webhook.payment_channel.deposit.confirmed"(ctx) {
      const event = ctx.params;
      if (event.data.is_final === true) {
        this.logger.info("Crediting confirmed deposit", {
          depositId: event.data.id,
        });
      }
    },
  },
});

await broker.start();

// Create a fiat-priced invoice (network omitted; payer chooses asset & network at checkout)
const invoice = await broker.call(
  "paymos.createInvoice",
  {
    project_id: process.env.PAYMOS_PROJECT_ID!,
    amount: "47.00",
    currency: "USD",
    external_order_id: "order-1001",
  },
  { meta: { serviceRole: "billing" } },
);
```

## Moleculer Web (`moleculer-web`) Raw-Body Webhook Route

`createMoleculerWebPaymosRoute` disables `moleculer-web`'s JSON/URL-encoded body parsers on the webhook route (`bodyParsers: { json: false, urlencoded: false }`) so exact unmodified raw bytes reach `X-Webhook-Signature` HMAC-SHA256 verification without affecting JSON parsing on your other API routes.

```ts
import ApiGateway from "moleculer-web";
import { createMoleculerWebPaymosRoute } from "@paymos/moleculer";

broker.createService({
  name: "api",
  mixins: [ApiGateway],
  settings: {
    port: 3000,
    routes: [
      // Option A: Verify at gateway & emit paymos.webhook.<event_type> + paymos.webhook.received
      createMoleculerWebPaymosRoute({
        path: "/webhooks/paymos",
        webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,
        toleranceSeconds: 300,
        maxBodyBytes: 1_048_576, // 1 MiB
        emitMode: "emit",
      }),

      // Option B: Forward exact raw bytes to a mesh service running PaymosServiceMixin
      // createMoleculerWebPaymosRoute({
      //   path: "/webhooks/paymos",
      //   serviceAction: "paymos.processWebhook",
      // }),

      // Regular JSON API routes continue parsing JSON normally
      {
        path: "/api",
        bodyParsers: { json: true },
      },
    ],
  },
});
```

## Standalone Webhooks Subpath (`@paymos/moleculer/webhooks`)

For lightweight services or edge workers that only need webhook verification and deduplication without importing Moleculer:

```ts
import {
  verifyPaymosWebhook,
  constructPaymosWebhookEvent,
  InMemoryWebhookDedupStore,
} from "@paymos/moleculer/webhooks";

const dedupStore = new InMemoryWebhookDedupStore({
  maxEntries: 10_000,
  ttlMs: 86_400_000,
  inFlightTtlMs: 300_000,
});

const event = constructPaymosWebhookEvent({
  secret: process.env.PAYMOS_WEBHOOK_SECRET,
  signatureHeader: req.headers["x-webhook-signature"] as string,
  rawBody,
  toleranceSeconds: 300,
});
```

## Available Mixin Actions

| Action | Credential | Default Mounted | Description |
| --- | --- | --- | --- |
| `createInvoice`, `getInvoice`, `listInvoices`, `confirmInvoicePayment` | Payment (`pk_*`) | Yes | Create, query, and confirm Paymos invoices |
| `createPaymentChannel`, `getPaymentChannel`, `listPaymentChannels`, `blockPaymentChannel`, `unblockPaymentChannel` | Payment (`pk_*`) | Yes | Manage static deposit channels |
| `getPaymentChannelDeposit`, `readPaymentChannelDeposits` | Payment (`pk_*`) | Yes | Inspect Payment Channel deposit feed |
| `getBalances` | Payout (`rk_*`) | Yes (requires `rk_*`) | Read available merchant balances |
| `getServerTime` | Unauthenticated | Yes | Read `GET /v1/time` |
| `processWebhook` | Webhook (`whsec_*`) | Yes | Verify HMAC, deduplicate, and emit Moleculer domain events |
| `cancelInvoice` | Payment (`pk_*`) | Opt-in (`allowCancel: true`) | Cancel an invoice with reason |
| `createRefund`, `getRefund`, `listRefunds` | Payment (`pk_*`) | Opt-in (`enableRefunds: true`) | Server-calculated invoice refunds (`full` / `overpayment`) |
| `createWithdrawal`, `getWithdrawal`, `listWithdrawals`, `cancelWithdrawal` | Payout (`rk_*`) | Opt-in (`enableWithdrawals: true`) | Create and manage withdrawals (requires separate `rk_*` key) |
| `simulatePayment`, `simulatePaymentChannelDeposit` | Test (`pk_test_*`) | Opt-in (`enableSandbox: true`) | Sandbox invoice and deposit simulation (rejects live keys) |
| `simulateRefund` | Test (`pk_test_*`) | Opt-in (`enableSandbox: true` + `enableRefunds: true`) | Sandbox refund terminal-status simulation |
| `simulateWithdrawalCompletion` | Test (`rk_test_*`) | Opt-in (`enableSandbox: true` + `enableWithdrawals: true`) | Sandbox withdrawal completion simulation |

## Security Guarantees

- **Mandatory fail-closed `authorize(ctx, operation)` for Merchant API actions:** Whenever Merchant API credentials (`client`, `payoutClient`, `apiKey`, `paymentApiKey`, `apiSecret`, `paymentApiSecret`, `payoutApiKey`, `payoutApiSecret`) are configured (directly or via `settings.paymos`), `authorize` is strictly required and omitting it throws `PaymosConfigurationError` immediately. At runtime, any non-webhook action invoked without `authorize` — or where `authorize` returns anything other than strict `true` or throws — fails closed with sanitized `403 PAYMOS_FORBIDDEN` without calling Paymos. Webhook-only services (`webhookSecret` without Merchant API credentials) may omit `authorize` for `processWebhook`, which authenticates strictly via Paymos HMAC-SHA256 `X-Webhook-Signature` (and still invokes `authorize` if provided).
- **Zero credential exposure in Moleculer registry:** Credentials are stored in closure + private `WeakMap` state, never on `this.settings`. Even if configured via `settings.paymos`, `$secureSettings` and lifecycle scrubbing strip all secret fields before `serviceSpecification` / `$node.services` / transporter `INFO` publication.
- **Canonical HMAC-SHA256 signing:** Signs `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_sha256_or_empty}` with `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp`. Enforces HTTPS for remote origins and all live keys, refuses `3xx` redirects, caps response body streaming, and scrubs secrets (including JSON `\uXXXX`, `\/`, and `%XX` obfuscation) with linear-time ASCII-safe redaction.
- **Hardened webhook verification & deduplication:** Verifies `X-Webhook-Signature` (`t={unix},v1={hex}` with multi-`v1=` 24-hour secret rotation and optional `string[]` secret arrays) via constant-time `crypto.timingSafeEqual`, rejects duplicate signature headers, enforces bounded raw-body size (`maxBodyBytes`, default `1 MiB`) and stream read timeout (`bodyReadTimeoutMs`, default `15s`), parses JSON with a prototype-pollution-safe reviver, validates all 18 canonical Paymos event types, and enforces `O(1)` TTL-bounded deduplication using monotonic `performance.now()` (`completed` -> `200 { received: true, duplicate: true }`, `in_flight` / `overloaded` -> `503` with `Retry-After: 5`).
- **RFC 9457 Problem Details:** All HTTP webhook errors return `application/problem+json; charset=utf-8` (`type: "https://paymos.io/docs/errors/codes#<code>"`) with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, static safe details (never leaking internal exception messages), and zero secret-presence oracles.

## Documentation & Links

- [Paymos](https://paymos.io)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Verify Webhook Signatures](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [Source Repository](https://github.com/Paymos-labs/moleculer-paymos)

## License

MIT © 2026 Paymos Labs
