import http from "node:http";
import type { AddressInfo } from "node:net";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { ServiceBroker } from "moleculer";
import { afterEach, describe, expect, it } from "vitest";
import {
  PaymosClient,
  PaymosConfigurationError,
  PaymosHttpClient,
  PaymosMoleculerError,
  PaymosServiceMixin,
  createMoleculerWebPaymosRoute,
  type ProcessWebhookResult,
} from "../src/index.js";
import { buildPaymosWebhookSignatureHeader } from "../src/webhooks.js";

const servers: http.Server[] = [];
const brokers: ServiceBroker[] = [];

afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop()!;
    await new Promise<void>((resolveClose) => s.close(() => resolveClose()));
  }
  while (brokers.length > 0) {
    const b = brokers.pop()!;
    await b.stop().catch(() => undefined);
  }
});

describe("Edge cases, full resource coverage, loopback HTTP mock & dual ESM/CJS exports", () => {
  it("exports PaymosClient as an alias of PaymosHttpClient", () => {
    expect(PaymosClient).toBe(PaymosHttpClient);
  });

  it("communicates with a real local HTTP mock server when test key + allowInsecureLocalhost: true", async () => {
    let seenAuth = "";
    let seenTimestamp = "";
    const server = http.createServer((req, res) => {
      seenAuth = String(req.headers.authorization ?? "");
      seenTimestamp = String(req.headers["x-request-timestamp"] ?? "");
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ server_time: 1700000123, invoice_id: "inv_live_mock" }));
    });
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as AddressInfo).port;

    const client = new PaymosHttpClient({
      apiKey: "pk_test_local",
      apiSecret: "sk_test_local",
      baseUrl: `http://127.0.0.1:${port}`,
      allowInsecureLocalhost: true,
      clock: () => 1_700_000_000_000,
    });

    const inv = await client.getInvoice("inv_live_mock");
    expect(inv.invoice_id).toBe("inv_live_mock");
    expect(seenAuth).toMatch(/^HMAC-SHA256 pk_test_local:[A-Za-z0-9+/=]+$/);
    expect(seenTimestamp).toBe("1700000000");
  });

  it("rejects conflicting apiKey and paymentApiKey aliases in PaymosServiceMixin", () => {
    expect(() =>
      PaymosServiceMixin({
        apiKey: "pk_test_a",
        paymentApiKey: "pk_test_b",
        apiSecret: "sk_test_s",
        authorize: () => true,
      }),
    ).toThrow(PaymosConfigurationError);
  });

  it("rejects passing the same PaymosHttpClient instance for both client and payoutClient", () => {
    const shared = new PaymosHttpClient({
      apiKey: "pk_test_shared",
      apiSecret: "sk_test_shared",
      payoutApiKey: "rk_test_shared",
      payoutApiSecret: "sk_test_shared_out",
      fetch: async () => new Response("{}"),
    });

    expect(() =>
      PaymosServiceMixin({
        client: shared,
        payoutClient: shared,
        authorize: () => true,
        enableWithdrawals: true,
      }),
    ).toThrow(PaymosConfigurationError);
  });

  it("rejects mixed test Payment client and live Payout client", () => {
    const payClient = new PaymosHttpClient({
      apiKey: "pk_test_one",
      apiSecret: "sk_test_one",
      fetch: async () => new Response("{}"),
    });
    const livePayoutClient = new PaymosHttpClient({
      payoutApiKey: "rk_live_two",
      payoutApiSecret: "sk_live_two",
      fetch: async () => new Response("{}"),
    });

    expect(() =>
      PaymosServiceMixin({
        client: payClient,
        payoutClient: livePayoutClient,
        authorize: () => true,
        enableWithdrawals: true,
      }),
    ).toThrow(PaymosConfigurationError);
  });

  it("fails closed with PaymosConfigurationError when Merchant API credentials are passed without authorize", () => {
    const payClient = new PaymosHttpClient({
      apiKey: "pk_test_edge",
      apiSecret: "sk_test_edge",
      fetch: async () => new Response("{}"),
    });
    const payoutClient = new PaymosHttpClient({
      payoutApiKey: "rk_test_edge",
      payoutApiSecret: "sk_test_edge",
      fetch: async () => new Response("{}"),
    });

    expect(() =>
      PaymosServiceMixin({ apiKey: "pk_test_edge", apiSecret: "sk_test_edge" }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      PaymosServiceMixin({ payoutApiKey: "rk_test_edge", payoutApiSecret: "sk_test_edge" }),
    ).toThrow(PaymosConfigurationError);
    expect(() => PaymosServiceMixin({ client: payClient })).toThrow(PaymosConfigurationError);
    expect(() => PaymosServiceMixin({ payoutClient })).toThrow(PaymosConfigurationError);
  });

  it("rejects invalid mixin options (emitMode, eventPrefix, webhookToleranceSeconds, webhookMaxBodyBytes)", () => {
    expect(() =>
      PaymosServiceMixin({ emitMode: "invalid" as "emit" }),
    ).toThrow(PaymosConfigurationError);
    expect(() => PaymosServiceMixin({ eventPrefix: "bad prefix!" })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => PaymosServiceMixin({ webhookToleranceSeconds: -1 })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => PaymosServiceMixin({ webhookToleranceSeconds: 100_000 })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => PaymosServiceMixin({ webhookMaxBodyBytes: 0 })).toThrow(
      PaymosConfigurationError,
    );
  });

  it("supports confirmInvoicePayment, block/unblock payment channels, deposits read/get, refund list/get/simulate, and withdrawal list/get/cancel/simulate", async () => {
    const seenPaths: string[] = [];
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);

    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_all",
          apiSecret: "sk_test_all",
          payoutApiKey: "rk_test_all",
          payoutApiSecret: "sk_test_all_out",
          authorize: () => true,
          enableRefunds: true,
          enableWithdrawals: true,
          enableSandbox: true,
          fetch: async (input, init) => {
            const url = new URL(String(input));
            seenPaths.push(`${init?.method ?? "GET"} ${url.pathname}${url.search}`);
            return new Response(JSON.stringify({ ok: true, items: [], next_cursor: null }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        }),
      ],
    });
    await broker.start();

    await broker.call("paymos.confirmInvoicePayment", {
      invoice_id: "inv_1",
      currency: "USDT",
      network: "TRC20",
    });
    await broker.call("paymos.blockPaymentChannel", { payment_channel_id: "pc_1" });
    await broker.call("paymos.unblockPaymentChannel", { payment_channel_id: "pc_1" });
    await broker.call("paymos.getPaymentChannelDeposit", { deposit_id: "pcd_1" });
    await broker.call("paymos.readPaymentChannelDeposits", {
      payment_channel_id: "pc_1",
      limit: 10,
    });
    await broker.call("paymos.simulatePaymentChannelDeposit", {
      payment_channel_id: "pc_1",
      amount: "15.00",
      currency: "USDC",
      network: "BASE",
      stage: "confirmed",
    });
    await broker.call("paymos.getRefund", { refund_id: "wdr_ref_1" });
    await broker.call("paymos.listRefunds", { invoice_id: "inv_1", limit: 5 });
    await broker.call("paymos.simulateRefund", { refund_id: "wdr_ref_1", status: "completed" });
    await broker.call("paymos.getWithdrawal", { withdrawal_id: "wdr_1" });
    await broker.call("paymos.listWithdrawals", { status: "completed", limit: 10 });
    await broker.call("paymos.cancelWithdrawal", {
      withdrawal_id: "wdr_1",
      reason: "Duplicate payout",
    });
    await broker.call("paymos.simulateWithdrawalCompletion", { withdrawal_id: "wdr_1" });

    expect(seenPaths).toEqual([
      "POST /v1/invoices/inv_1/confirm-payment",
      "POST /v1/payment-channels/pc_1/block",
      "POST /v1/payment-channels/pc_1/unblock",
      "GET /v1/payment-channel-deposits/pcd_1",
      "GET /v1/payment-channel-deposits?limit=10&payment_channel_id=pc_1",
      "POST /v1/sandbox/payment-channels/pc_1/simulate-deposit",
      "GET /v1/refunds/wdr_ref_1",
      "GET /v1/refunds?invoice_id=inv_1&limit=5",
      "POST /v1/sandbox/refunds/wdr_ref_1/simulate",
      "GET /v1/withdrawals/wdr_1",
      "GET /v1/withdrawals?limit=10&status=completed",
      "POST /v1/withdrawals/wdr_1/cancel",
      "POST /v1/sandbox/withdrawals/wdr_1/simulate-completion",
    ]);
  });

  it("supports rawBodyBase64 in processWebhook and rejects plain JS objects as rawBody", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_b64",
          webhookNowSeconds: () => 1700000000,
        }),
      ],
    });
    await broker.start();

    const body = JSON.stringify({
      event_id: "evt_b64",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_b64" },
    });
    const sig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_b64",
      timestamp: 1700000000,
      rawBody: body,
    });

    const ok = (await broker.call("paymos.processWebhook", {
      rawBodyBase64: Buffer.from(body, "utf8").toString("base64"),
      signatureHeader: sig,
    })) as ProcessWebhookResult;
    expect(ok.eventId).toBe("evt_b64");

    // Passing a pre-parsed object instead of raw bytes fails closed with 400
    const bad = (await broker
      .call("paymos.processWebhook", {
        rawBody: { event_id: "evt_obj" },
        signatureHeader: sig,
      })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(bad).toBeInstanceOf(PaymosMoleculerError);
    expect(bad.code).toBe(400);
  });

  it("supports allowUnknownWebhookEvents: true while still rejecting prototype property names", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "paymosFuture",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_future",
          webhookNowSeconds: () => 1700000000,
          allowUnknownWebhookEvents: true,
        }),
      ],
    });
    await broker.start();

    const futureBody = JSON.stringify({
      event_id: "evt_future_1",
      event_type: "invoice.future_state",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_f1" },
    });
    const futureSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_future",
      timestamp: 1700000000,
      rawBody: futureBody,
    });
    const ok = (await broker.call("paymosFuture.processWebhook", {
      rawBody: futureBody,
      signatureHeader: futureSig,
    })) as ProcessWebhookResult;
    expect(ok.emittedEvents).toContain("paymos.webhook.invoice.future_state");

    const protoBody = JSON.stringify({
      event_id: "evt_proto_1",
      event_type: "constructor",
      version: 1,
      occurred_at: 1700000000,
      data: {},
    });
    const protoSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_future",
      timestamp: 1700000000,
      rawBody: protoBody,
    });
    const rejected = (await broker
      .call("paymosFuture.processWebhook", {
        rawBody: protoBody,
        signatureHeader: protoSig,
      })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(rejected.code).toBe(400);
  });

  it("maps upstream 400, 401, 404, 429, 503, and timeout errors to sanitized PaymosMoleculerError with retryable flags", async () => {
    const scenarios: Array<{
      status: number;
      expectedCode: number;
      expectedType: string;
      retryable: boolean;
    }> = [
      { status: 400, expectedCode: 400, expectedType: "PAYMOS_BAD_REQUEST", retryable: false },
      { status: 401, expectedCode: 401, expectedType: "PAYMOS_UNAUTHORIZED", retryable: false },
      { status: 404, expectedCode: 404, expectedType: "PAYMOS_NOT_FOUND", retryable: false },
      { status: 429, expectedCode: 429, expectedType: "PAYMOS_RATE_LIMITED", retryable: true },
      { status: 503, expectedCode: 503, expectedType: "PAYMOS_UNAVAILABLE", retryable: true },
    ];

    for (const sc of scenarios) {
      const broker = new ServiceBroker({ logger: false });
      brokers.push(broker);
      broker.createService({
        name: "paymosErr",
        mixins: [
          PaymosServiceMixin({
            apiKey: "pk_test_err",
            apiSecret: "sk_test_err",
            authorize: () => true,
            retry: false,
            fetch: async () =>
              new Response(
                JSON.stringify({
                  title: "Upstream",
                  detail: "Secret leak sk_test_err internal info",
                  status: sc.status,
                  code: "upstream_code",
                }),
                { status: sc.status, headers: { "content-type": "application/json" } },
              ),
          }),
        ],
      });
      await broker.start();

      const err = (await broker
        .call("paymosErr.getInvoice", { invoice_id: "inv_1" })
        .catch((e: unknown) => e)) as PaymosMoleculerError;
      expect(err).toBeInstanceOf(PaymosMoleculerError);
      expect(err.code).toBe(sc.expectedCode);
      expect(err.type).toBe(sc.expectedType);
      expect(err.retryable).toBe(sc.retryable);
      expect(err.message).not.toContain("Secret leak");
      expect(err.message).not.toContain("sk_test_err");
    }
  });

  it("handles async webhookSecret resolver and fails closed when resolver throws", async () => {
    let resolverCalls = 0;
    const route = createMoleculerWebPaymosRoute({
      nowSeconds: 1700000000,
      webhookSecret: async () => {
        resolverCalls += 1;
        throw new Error("KMS unreachable");
      },
      onEvent: async () => undefined,
    });

    const server = http.createServer((req, res) => {
      void route.handleRequest(req, res);
    });
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as AddressInfo).port;

    // Missing signature does NOT even invoke async resolver
    const missingResp = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(missingResp.status).toBe(401);
    expect(resolverCalls).toBe(0);

    // Valid-syntax fresh signature invokes resolver -> resolver throws -> safe 401 without KMS leak
    const resp = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1700000000,v1=${"a".repeat(64)}`,
      },
      body: "{}",
    });
    expect(resp.status).toBe(401);
    expect(resolverCalls).toBe(1);
    const json = (await resp.json()) as Record<string, unknown>;
    expect(json.code).toBe("invalid_signature");
    expect(JSON.stringify(json)).not.toContain("KMS");
  });

  it("validates createMoleculerWebPaymosRoute configuration fail-closed", () => {
    expect(() => createMoleculerWebPaymosRoute({ path: "no-leading-slash" })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => createMoleculerWebPaymosRoute({ path: "/webhooks?x=1" })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => createMoleculerWebPaymosRoute({ maxBodyBytes: 0 })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => createMoleculerWebPaymosRoute({ toleranceSeconds: -5 })).toThrow(
      PaymosConfigurationError,
    );
    expect(() => createMoleculerWebPaymosRoute({ signatureHeader: "Bad Header\r\n" })).toThrow(
      PaymosConfigurationError,
    );
  });

  it("rejects path traversal and invalid URL segments in PaymosHttpClient", async () => {
    const client = new PaymosHttpClient({
      apiKey: "pk_test_path",
      apiSecret: "sk_test_path",
      fetch: async () => new Response("{}"),
    });

    await expect(client.request("GET", "/v1/../admin")).rejects.toThrow(PaymosConfigurationError);
    await expect(client.request("GET", "/v1/%2e%2e/admin")).rejects.toThrow(
      PaymosConfigurationError,
    );
    await expect(client.request("GET", "//evil.com/v1")).rejects.toThrow(PaymosConfigurationError);
    expect(() => client.getInvoice("../inv_1")).toThrow(PaymosConfigurationError);
    expect(() => client.getInvoice("inv/1")).toThrow(PaymosConfigurationError);
  });

  it("loads dual ESM and CJS built artifacts cleanly for both '.' and './webhooks' entrypoints", async () => {
    const require = createRequire(import.meta.url);
    const pkgPath = resolve(process.cwd(), "package.json");
    const pkg = require(pkgPath) as {
      sideEffects: boolean;
      dependencies?: Record<string, string>;
      peerDependencies: Record<string, string>;
    };
    expect(pkg.sideEffects).toBe(false);
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.peerDependencies.moleculer).toBe("^0.14.0 || ^0.15.0");

    const cjsRoot = require(resolve(process.cwd(), "dist/cjs/index.js")) as Record<string, unknown>;
    const cjsWebhooks = require(resolve(process.cwd(), "dist/cjs/webhooks.js")) as Record<
      string,
      unknown
    >;
    expect(typeof cjsRoot.PaymosServiceMixin).toBe("function");
    expect(typeof cjsRoot.createMoleculerWebPaymosRoute).toBe("function");
    expect(typeof cjsRoot.PaymosHttpClient).toBe("function");
    expect(typeof cjsRoot.PaymosMoleculerError).toBe("function");
    expect(typeof cjsWebhooks.verifyPaymosWebhook).toBe("function");
    expect(typeof cjsWebhooks.InMemoryWebhookDedupStore).toBe("function");

    const esmRoot = (await import("../dist/esm/index.js")) as Record<string, unknown>;
    const esmWebhooks = (await import("../dist/esm/webhooks.js")) as Record<string, unknown>;
    expect(typeof esmRoot.PaymosServiceMixin).toBe("function");
    expect(typeof esmRoot.createMoleculerWebPaymosRoute).toBe("function");
    expect(typeof esmWebhooks.verifyPaymosWebhook).toBe("function");
    expect(typeof esmWebhooks.InMemoryWebhookDedupStore).toBe("function");
  });
});
