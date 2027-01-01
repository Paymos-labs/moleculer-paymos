import { inspect } from "node:util";
import { ServiceBroker, type Context } from "moleculer";
import { afterEach, describe, expect, it } from "vitest";
import {
  InMemoryWebhookDedupStore,
  PaymosConfigurationError,
  PaymosHttpClient,
  PaymosMoleculerError,
  PaymosServiceMixin,
  type PaymosWebhookEvent,
  type ProcessWebhookResult,
} from "../src/index.js";
import { buildPaymosWebhookSignatureHeader } from "../src/webhooks.js";

function jsonResp(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

const brokers: ServiceBroker[] = [];

async function startBroker(): Promise<ServiceBroker> {
  const broker = new ServiceBroker({ logger: false });
  brokers.push(broker);
  return broker;
}

afterEach(async () => {
  while (brokers.length > 0) {
    const b = brokers.pop()!;
    await b.stop().catch(() => undefined);
  }
});

describe("PaymosServiceMixin on a real Moleculer ServiceBroker", () => {
  it("executes core payment, channel, deposit, balance & time actions and enforces Fastest-Validator params", async () => {
    const requests: { method: string; url: string; auth: string | null; body: string | null }[] = [];
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const headers = init?.headers as Headers;
      const url = String(input);
      requests.push({
        method: init?.method ?? "GET",
        url,
        auth: headers.get("authorization"),
        body: init?.body ? String(init.body) : null,
      });

      if (url.endsWith("/v1/invoices") && init?.method === "POST") {
        return jsonResp({
          invoice_id: "inv_100",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_100",
          order: { external_id: "ord-100", amount: "25.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      }
      if (url.endsWith("/v1/invoices/inv_100")) {
        return jsonResp({ invoice_id: "inv_100", status: "paid" });
      }
      if (url.includes("/v1/invoices?")) {
        return jsonResp({ items: [{ invoice_id: "inv_100" }], next_cursor: null });
      }
      if (url.endsWith("/v1/payment-channels") && init?.method === "POST") {
        return jsonResp({ id: "pc_1", project_id: "prj_1", external_id: "cust-1", status: "active" });
      }
      if (url.endsWith("/v1/payment-channels/pc_1")) {
        return jsonResp({ id: "pc_1", status: "active" });
      }
      if (url.includes("/v1/payment-channels")) {
        return jsonResp({ items: [{ id: "pc_1" }], next_cursor: null });
      }
      if (url.endsWith("/v1/balances")) {
        return jsonResp([{ currency: "USDT", available: "120.50" }]);
      }
      if (url.endsWith("/v1/time")) {
        return jsonResp({ server_time: 1700000000 });
      }
      return jsonResp({});
    };

    const broker = await startBroker();
    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_mesh123",
          apiSecret: "sk_test_meshSecret123",
          payoutApiKey: "rk_test_payout123",
          payoutApiSecret: "sk_test_payoutSecret123",
          authorize: () => true,
          fetch: mockFetch,
          clock: () => 1_700_000_000_000,
        }),
      ],
    });
    await broker.start();

    const created = (await broker.call("paymos.createInvoice", {
      project_id: "prj_1",
      amount: "25.00",
      currency: "USD",
      external_order_id: "ord-100",
    })) as { invoice_id: string };
    expect(created.invoice_id).toBe("inv_100");

    const fetched = (await broker.call("paymos.getInvoice", {
      invoice_id: "inv_100",
    })) as { invoice_id: string };
    expect(fetched.invoice_id).toBe("inv_100");

    const listed = (await broker.call("paymos.listInvoices", {
      project_id: "prj_1",
      status: ["paid", "paid_over"],
      limit: 20,
    })) as { items: unknown[] };
    expect(listed.items).toHaveLength(1);

    const channel = (await broker.call("paymos.createPaymentChannel", {
      project_id: "prj_1",
      external_id: "cust-1",
    })) as { id: string };
    expect(channel.id).toBe("pc_1");

    const fetchedChannel = (await broker.call("paymos.getPaymentChannel", {
      payment_channel_id: "pc_1",
    })) as { id: string };
    expect(fetchedChannel.id).toBe("pc_1");

    const listedChannels = (await broker.call("paymos.listPaymentChannels", {})) as {
      items: unknown[];
    };
    expect(listedChannels.items).toHaveLength(1);

    const balances = await broker.call<Array<{ currency: string; available: string }>>(
      "paymos.getBalances",
    );
    expect(balances).toEqual([{ currency: "USDT", available: "120.50" }]);

    // Verify getBalances signed with Payout rk_test_* key, NOT Payment pk_test_* key!
    const balanceReq = requests.find((r) => r.url.endsWith("/v1/balances"));
    expect(balanceReq?.auth).toMatch(/^HMAC-SHA256 rk_test_payout123:/);

    const time = await broker.call<{ server_time: number }>("paymos.getServerTime");
    expect(time.server_time).toBe(1700000000);
    const timeReq = requests.find((r) => r.url.endsWith("/v1/time"));
    expect(timeReq?.auth).toBeNull();

    // Fastest-Validator rejects invalid params cleanly
    await expect(
      broker.call("paymos.createInvoice", {
        project_id: "",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-invalid",
      }),
    ).rejects.toMatchObject({ code: 422, type: "VALIDATION_ERROR" });
  });

  it("NEVER exposes credentials in $node.services, service.settings, schema, originalSchema, or util.inspect (both closure & settings.paymos)", async () => {
    const secrets = [
      "pk_test_ClosureKey999",
      "sk_test_ClosureSec999",
      "rk_test_ClosurePay999",
      "sk_test_ClosurePaySec999",
      "whsec_ClosureWh999",
      "pk_test_SettingsKey888",
      "sk_test_SettingsSec888",
      "whsec_SettingsWh888",
    ];

    const broker = await startBroker();
    const closureSvc = broker.createService({
      name: "paymosClosure",
      mixins: [
        PaymosServiceMixin({
          paymentApiKey: "pk_test_ClosureKey999",
          apiSecret: "sk_test_ClosureSec999",
          payoutApiKey: "rk_test_ClosurePay999",
          payoutApiSecret: "sk_test_ClosurePaySec999",
          webhookSecret: "whsec_ClosureWh999",
          authorize: () => true,
          fetch: async () => jsonResp({ invoice_id: "inv_closure" }),
        }),
      ],
    });

    const settingsSvc = broker.createService({
      name: "paymosSettings",
      mixins: [PaymosServiceMixin()],
      settings: {
        publicFlag: "visible-ok",
        paymos: {
          apiKey: "pk_test_SettingsKey888",
          apiSecret: "sk_test_SettingsSec888",
          webhookSecret: "whsec_SettingsWh888",
          authorize: () => true,
          fetch: async () => jsonResp({ invoice_id: "inv_settings" }),
        },
      },
    });

    await broker.start();

    // Both services remain fully operational after scrubbing!
    expect(
      ((await broker.call("paymosClosure.getInvoice", { invoice_id: "inv_1" })) as {
        invoice_id: string;
      }).invoice_id,
    ).toBe("inv_closure");
    expect(
      ((await broker.call("paymosSettings.getInvoice", { invoice_id: "inv_2" })) as {
        invoice_id: string;
      }).invoice_id,
    ).toBe("inv_settings");

    // Inspect Moleculer registry ($node.services), service settings, schemas, and util.inspect!
    const registryServices = await broker.call("$node.services", {
      withActions: true,
      withEvents: true,
      skipInternal: false,
    });

    const serializedRegistry = JSON.stringify(registryServices);
    const serializedClosure =
      JSON.stringify(closureSvc.settings) +
      inspect(closureSvc.settings) +
      inspect(closureSvc.schema.settings) +
      inspect((closureSvc as unknown as Record<string, unknown>)._serviceSpecification);
    const serializedSettings =
      JSON.stringify(settingsSvc.settings) +
      inspect(settingsSvc.settings) +
      inspect(settingsSvc.schema.settings) +
      inspect((settingsSvc as unknown as Record<string, unknown>).originalSchema) +
      inspect((settingsSvc as unknown as Record<string, unknown>)._serviceSpecification);

    const combined = serializedRegistry + serializedClosure + serializedSettings;
    for (const secret of secrets) {
      expect(combined).not.toContain(secret);
    }
    // Non-secret user settings remain intact
    expect(settingsSvc.settings.publicFlag).toBe("visible-ok");
  });

  it("enforces fail-closed opt-in gates for cancelInvoice, refunds, withdrawals, and sandbox simulations", async () => {
    // 1. Default mixin does NOT mount privileged actions at all
    const broker = await startBroker();
    broker.createService({
      name: "paymosDefault",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_gate",
          apiSecret: "sk_test_gate",
          authorize: () => true,
          fetch: async () => jsonResp({}),
        }),
      ],
    });
    await broker.start();

    await expect(
      broker.call("paymosDefault.cancelInvoice", { invoice_id: "inv_1", reason: "test" }),
    ).rejects.toMatchObject({ type: "SERVICE_NOT_FOUND" });
    await expect(
      broker.call("paymosDefault.createRefund", {
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref-1",
      }),
    ).rejects.toMatchObject({ type: "SERVICE_NOT_FOUND" });
    await expect(
      broker.call("paymosDefault.createWithdrawal", {
        destination_address: "TAddr",
        network: "TRC20",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "w-1",
      }),
    ).rejects.toMatchObject({ type: "SERVICE_NOT_FOUND" });
    await expect(
      broker.call("paymosDefault.simulatePayment", { invoice_id: "inv_1", stage: "paid" }),
    ).rejects.toMatchObject({ type: "SERVICE_NOT_FOUND" });

    // getBalances without payout rk_* key fails closed with 403
    await expect(broker.call("paymosDefault.getBalances")).rejects.toMatchObject({
      code: 403,
      type: "PAYMOS_PAYOUT_NOT_CONFIGURED",
    });

    // 2. enableWithdrawals: true without payout rk_* credentials fails closed at creation
    const broker2 = await startBroker();
    expect(() =>
      broker2.createService({
        name: "badWithdrawals",
        mixins: [
          PaymosServiceMixin({
            apiKey: "pk_test_only",
            apiSecret: "sk_test_only",
            authorize: () => true,
            enableWithdrawals: true,
          }),
        ],
      }),
    ).toThrow(PaymosConfigurationError);

    // 3. enableSandbox: true with live key pk_live_* fails closed immediately!
    expect(() =>
      PaymosServiceMixin({
        apiKey: "pk_live_prod",
        apiSecret: "sk_live_prod",
        authorize: () => true,
        enableSandbox: true,
      }),
    ).toThrow(PaymosConfigurationError);

    // 4. Opt-in gates enabled properly with valid test + payout rk_test_* keys succeed
    let lastAuth = "";
    const broker3 = await startBroker();
    broker3.createService({
      name: "paymosFull",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_full",
          apiSecret: "sk_test_full",
          payoutApiKey: "rk_test_full",
          payoutApiSecret: "sk_test_full_payout",
          authorize: () => true,
          allowCancel: true,
          enableRefunds: true,
          enableWithdrawals: true,
          enableSandbox: true,
          fetch: async (input, init) => {
            lastAuth = (init?.headers as Headers).get("authorization") ?? "";
            const url = String(input);
            if (url.includes("/cancel")) return jsonResp({ invoice_id: "inv_1", status: "cancelled" });
            if (url.includes("/v1/refunds")) return jsonResp({ withdrawal_id: "wdr_ref1", type: "refund" });
            if (url.includes("/v1/withdrawals")) return jsonResp({ withdrawal_id: "wdr_1", status: "created" });
            if (url.includes("/simulate-payment")) return jsonResp({ invoice_id: "inv_1", status: "paid" });
            return jsonResp({});
          },
        }),
      ],
    });
    await broker3.start();

    const cancelled = (await broker3.call("paymosFull.cancelInvoice", {
      invoice_id: "inv_1",
      reason: "Customer cancelled",
    })) as { status: string };
    expect(cancelled.status).toBe("cancelled");

    // createRefund enforces $$strict (rejects extra forbidden 'amount' field at Moleculer validator)
    await expect(
      broker3.call("paymosFull.createRefund", {
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref-bad",
        amount: "10.00",
      }),
    ).rejects.toMatchObject({ code: 422, type: "VALIDATION_ERROR" });

    const refund = (await broker3.call("paymosFull.createRefund", {
      invoice_id: "inv_1",
      mode: "overpayment",
      external_order_id: "ref-ok",
    })) as { withdrawal_id: string };
    expect(refund.withdrawal_id).toBe("wdr_ref1");
    expect(lastAuth).toMatch(/^HMAC-SHA256 pk_test_full:/);

    const withdrawal = (await broker3.call("paymosFull.createWithdrawal", {
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRC20",
      currency: "USDT",
      amount: "50.00",
      external_order_id: "wdr-ord-1",
    })) as { withdrawal_id: string };
    expect(withdrawal.withdrawal_id).toBe("wdr_1");
    expect(lastAuth).toMatch(/^HMAC-SHA256 rk_test_full:/);

    const simulated = (await broker3.call("paymosFull.simulatePayment", {
      invoice_id: "inv_1",
      stage: "paid",
    })) as { status: string };
    expect(simulated.status).toBe("paid");
  });

  it("enforces strictly fail-closed authorize(ctx, operation) RBAC hook without leaking thrown errors", async () => {
    const broker = await startBroker();
    broker.createService({
      name: "paymosRbac",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_rbac",
          apiSecret: "sk_test_rbac",
          fetch: async () => jsonResp({ invoice_id: "inv_rbac" }),
          authorize: async (ctx, operation) => {
            const role = (ctx.meta as Record<string, unknown>)?.role;
            if (role === "admin") return true;
            if (role === "truthy-string") return "yes" as unknown as boolean;
            if (role === "throw") {
              throw new Error("Internal policy DB crash sk_live_PolicyLeak999");
            }
            if (role === "only-get" && operation === "getInvoice") return true;
            return false;
          },
        }),
      ],
    });
    await broker.start();

    // Explicit `true` succeeds
    const ok = (await broker.call(
      "paymosRbac.getInvoice",
      { invoice_id: "inv_rbac" },
      { meta: { role: "only-get" } },
    )) as { invoice_id: string };
    expect(ok.invoice_id).toBe("inv_rbac");

    // Returning false, non-boolean truthy value, or throwing ALL deny with sanitized 403
    for (const role of ["guest", "truthy-string", "throw"]) {
      let caught: unknown;
      try {
        await broker.call("paymosRbac.getInvoice", { invoice_id: "inv_rbac" }, { meta: { role } });
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(PaymosMoleculerError);
      const err = caught as PaymosMoleculerError;
      expect(err.code).toBe(403);
      expect(err.type).toBe("PAYMOS_FORBIDDEN");
      expect(err.message).toBe("Access denied for this Paymos operation.");
      expect(err.message).not.toContain("PolicyLeak999");
      expect(err.message).not.toContain("Internal policy DB");
    }
  });

  it("verifies webhooks in processWebhook, emits domain events (emit & broadcast), enforces 503 in_flight dedup, and releases lock on failure", async () => {
    const specificReceived: PaymosWebhookEvent[] = [];
    const genericReceived: PaymosWebhookEvent[] = [];
    let releaseFirstHandler: (() => void) | null = null;
    let shouldFailHandler = false;

    const dedupStore = new InMemoryWebhookDedupStore({ maxEntries: 100 });
    const broker = await startBroker();

    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_mesh_secret",
          webhookNowSeconds: () => 1700000000,
          webhookDedupStore: dedupStore,
          emitMode: "emit",
          onWebhookEvent: async (event) => {
            if (shouldFailHandler) {
              throw new Error("DB deadlock with secret sk_live_HandlerSecret999");
            }
            if (event.event_id === "evt_concurrent") {
              await new Promise<void>((resolve) => {
                releaseFirstHandler = resolve;
              });
            }
          },
        }),
      ],
    });

    broker.createService({
      name: "orderFulfiller",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          specificReceived.push(ctx.params);
        },
        "paymos.webhook.received"(ctx: Context<PaymosWebhookEvent>) {
          genericReceived.push(ctx.params);
        },
      },
    });

    await broker.start();

    // 1. Valid signed delivery emits both paymos.webhook.invoice.paid and paymos.webhook.received
    const body1 = JSON.stringify({
      event_id: "evt_101",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_101" },
    });
    const sig1 = buildPaymosWebhookSignatureHeader({
      secret: "whsec_mesh_secret",
      timestamp: 1700000000,
      rawBody: body1,
    });

    const res1 = (await broker.call("paymos.processWebhook", {
      rawBody: Buffer.from(body1, "utf8"),
      signatureHeader: sig1,
    })) as ProcessWebhookResult;
    expect(res1).toEqual({
      received: true,
      duplicate: false,
      eventId: "evt_101",
      eventType: "invoice.paid",
      emittedEvents: ["paymos.webhook.invoice.paid", "paymos.webhook.received"],
    });
    expect(specificReceived).toHaveLength(1);
    expect(genericReceived).toHaveLength(1);

    // 2. Duplicate delivery returns idempotent duplicate: true WITHOUT re-emitting
    const resDup = (await broker.call("paymos.processWebhook", {
      rawBody: body1,
      signatureHeader: sig1,
    })) as ProcessWebhookResult;
    expect(resDup.duplicate).toBe(true);
    expect(resDup.emittedEvents).toEqual([]);
    expect(specificReceived).toHaveLength(1);

    // 3. Concurrent in_flight delivery throws retryable 503 with retryAfter: 5
    const bodyConc = JSON.stringify({
      event_id: "evt_concurrent",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_conc" },
    });
    const sigConc = buildPaymosWebhookSignatureHeader({
      secret: "whsec_mesh_secret",
      timestamp: 1700000000,
      rawBody: bodyConc,
    });

    const firstCall = broker.call("paymos.processWebhook", {
      rawBody: bodyConc,
      signatureHeader: sigConc,
    }) as Promise<ProcessWebhookResult>;
    // Wait one microtask tick for first call to acquire lock
    await new Promise((r) => setTimeout(r, 10));

    let inFlightErr: unknown;
    try {
      await broker.call("paymos.processWebhook", {
        rawBody: bodyConc,
        signatureHeader: sigConc,
      });
    } catch (e) {
      inFlightErr = e;
    }
    expect(inFlightErr).toBeInstanceOf(PaymosMoleculerError);
    const err503 = inFlightErr as PaymosMoleculerError;
    expect(err503.code).toBe(503);
    expect(err503.retryable).toBe(true);
    expect(err503.data).toMatchObject({ code: "event_in_flight", retryAfter: 5 });

    releaseFirstHandler!();
    const firstResult = await firstCall;
    expect(firstResult.received).toBe(true);

    // 4. Handler error releases lock, NEVER leaks internal error message, and retry succeeds!
    shouldFailHandler = true;
    const bodyRetry = JSON.stringify({
      event_id: "evt_retry_after_fail",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_retry" },
    });
    const sigRetry = buildPaymosWebhookSignatureHeader({
      secret: "whsec_mesh_secret",
      timestamp: 1700000000,
      rawBody: bodyRetry,
    });

    let failErr: unknown;
    try {
      await broker.call("paymos.processWebhook", {
        rawBody: bodyRetry,
        signatureHeader: sigRetry,
      });
    } catch (e) {
      failErr = e;
    }
    expect(failErr).toBeInstanceOf(PaymosMoleculerError);
    expect((failErr as PaymosMoleculerError).code).toBe(500);
    expect((failErr as PaymosMoleculerError).message).toBe("Webhook handler failed.");
    expect((failErr as PaymosMoleculerError).message).not.toContain("deadlock");
    expect((failErr as PaymosMoleculerError).message).not.toContain("HandlerSecret999");

    shouldFailHandler = false;
    const retryOk = (await broker.call("paymos.processWebhook", {
      rawBody: bodyRetry,
      signatureHeader: sigRetry,
    })) as ProcessWebhookResult;
    expect(retryOk.duplicate).toBe(false);

    // 5. Broadcast mode delivers to multiple distinct listener services
    const broadcastBroker = await startBroker();
    const b1: string[] = [];
    const b2: string[] = [];
    broadcastBroker.createService({
      name: "paymosBroadcast",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_bc",
          webhookNowSeconds: () => 1700000000,
          emitMode: "broadcast",
        }),
      ],
    });
    broadcastBroker.createService({
      name: "listenerA",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          b1.push(ctx.params.event_id);
        },
      },
    });
    broadcastBroker.createService({
      name: "listenerB",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          b2.push(ctx.params.event_id);
        },
      },
    });
    await broadcastBroker.start();

    const sigBc = buildPaymosWebhookSignatureHeader({
      secret: "whsec_bc",
      timestamp: 1700000000,
      rawBody: body1,
    });
    await broadcastBroker.call("paymosBroadcast.processWebhook", {
      rawBody: body1,
      signatureHeader: sigBc,
    });
    expect(b1).toEqual(["evt_101"]);
    expect(b2).toEqual(["evt_101"]);
  });

  it("exposes zero secret-presence oracle when webhookSecret is unconfigured and rejects oversized bodies", async () => {
    const broker = await startBroker();
    broker.createService({
      name: "unconfigured",
      mixins: [
        PaymosServiceMixin({
          webhookMaxBodyBytes: 64,
        }),
      ],
    });
    await broker.start();

    // Missing vs malformed vs forged signature ALL produce identical 401 invalid_signature
    const e1 = (await broker
      .call("unconfigured.processWebhook", { rawBody: "{}" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    const e2 = (await broker
      .call("unconfigured.processWebhook", { rawBody: "{}", signatureHeader: "bad" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(e1.code).toBe(401);
    expect(e2.code).toBe(401);
    expect(e1.toProblemDetails()).toEqual(e2.toProblemDetails());

    // Configured secret with oversized body returns 413
    const broker2 = await startBroker();
    broker2.createService({
      name: "sized",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_sized",
          webhookMaxBodyBytes: 32,
        }),
      ],
    });
    await broker2.start();

    const e413 = (await broker2
      .call("sized.processWebhook", {
        rawBody: "x".repeat(64),
        signatureHeader: "t=1700000000,v1=" + "a".repeat(64),
      })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(e413.code).toBe(413);
    expect(e413.type).toBe("PAYMOS_PAYLOAD_TOO_LARGE");
  });

  it("enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test BEFORE dedup acquisition and emission (R10-A5-02)", async () => {
    // 1. Static config mismatch throws PaymosConfigurationError at service creation
    expect(() =>
      PaymosServiceMixin({
        apiKey: "pk_live_mol_1",
        apiSecret: "sk_live_mol_1",
        webhookSecret: "whsec_test_mismatch",
        authorize: () => true,
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      PaymosServiceMixin({
        apiKey: "pk_test_mol_1",
        apiSecret: "sk_test_mol_1",
        webhookSecret: ["whsec_test_ok", "whsec_live_mixed"],
        authorize: () => true,
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      PaymosServiceMixin({
        environment: "production",
        webhookSecret: "whsec_test_mismatch",
      }),
    ).toThrow(PaymosConfigurationError);

    // 2. Runtime strict boolean data.is_test check rejects with 403 environment_mismatch BEFORE dedup & event emission
    const dedupStore = new InMemoryWebhookDedupStore({ maxEntries: 50 });
    const emitted: PaymosWebhookEvent[] = [];
    const hookCalls: PaymosWebhookEvent[] = [];
    const liveSecret = "whsec_live_mol_parity";
    const broker = await startBroker();

    broker.createService({
      name: "paymosLive",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_live_mol_parity",
          apiSecret: "sk_live_mol_parity",
          webhookSecret: liveSecret,
          authorize: () => true,
          webhookNowSeconds: () => 1700000000,
          webhookDedupStore: dedupStore,
          onWebhookEvent: (event) => {
            hookCalls.push(event);
          },
        }),
      ],
    });
    broker.createService({
      name: "liveListener",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          emitted.push(ctx.params);
        },
      },
    });
    await broker.start();

    for (const [idx, badData] of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_1" },
      { invoice_id: "inv_1", is_test: "false" },
      { invoice_id: "inv_1", is_test: 0 },
      { invoice_id: "inv_1", is_test: null },
    ].entries()) {
      const badBody = JSON.stringify({
        event_id: `evt_mol_bad_${idx}`,
        event_type: "invoice.paid",
        version: 1,
        occurred_at: 1700000000,
        data: badData,
      });
      const sig = buildPaymosWebhookSignatureHeader({
        secret: liveSecret,
        timestamp: 1700000000,
        rawBody: badBody,
      });
      const err = (await broker
        .call("paymosLive.processWebhook", { rawBody: badBody, signatureHeader: sig })
        .catch((e: unknown) => e)) as PaymosMoleculerError;
      expect(err).toBeInstanceOf(PaymosMoleculerError);
      expect(err.code).toBe(403);
      expect(err.type).toBe("PAYMOS_ENVIRONMENT_MISMATCH");
      expect(err.data).toMatchObject({ code: "environment_mismatch" });
    }
    expect(dedupStore.size).toBe(0);
    expect(hookCalls).toHaveLength(0);
    expect(emitted).toHaveLength(0);

    // Valid live event with is_test: false succeeds
    const okBody = JSON.stringify({
      event_id: "evt_mol_live_ok",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_ok", is_test: false },
    });
    const okSig = buildPaymosWebhookSignatureHeader({
      secret: liveSecret,
      timestamp: 1700000000,
      rawBody: okBody,
    });
    const res = (await broker.call("paymosLive.processWebhook", {
      rawBody: okBody,
      signatureHeader: okSig,
    })) as ProcessWebhookResult;
    expect(res.received).toBe(true);
    expect(dedupStore.completedCount).toBe(1);
    expect(hookCalls).toHaveLength(1);
    expect(emitted).toHaveLength(1);
  });

  it("security [Class 1]: requires authorize for Merchant API credentials (direct & settings.paymos), fails closed 403 PAYMOS_FORBIDDEN, and keeps webhook-only processWebhook working", async () => {
    // 1. Eager constructor failure when any Merchant API credential form is supplied without authorize
    const payClient = new PaymosHttpClient({
      apiKey: "pk_test_noauth_client",
      apiSecret: "sk_test_noauth_client",
      fetch: async () => jsonResp({}),
    });
    const payoutClient = new PaymosHttpClient({
      payoutApiKey: "rk_test_noauth_payout",
      payoutApiSecret: "sk_test_noauth_payout",
      fetch: async () => jsonResp({}),
    });

    expect(() =>
      PaymosServiceMixin({ apiKey: "pk_test_noauth", apiSecret: "sk_test_noauth" }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      PaymosServiceMixin({ paymentApiKey: "pk_test_noauth", paymentApiSecret: "sk_test_noauth" }),
    ).toThrow(PaymosConfigurationError);
    expect(() =>
      PaymosServiceMixin({ payoutApiKey: "rk_test_noauth", payoutApiSecret: "sk_test_noauth" }),
    ).toThrow(PaymosConfigurationError);
    expect(() => PaymosServiceMixin({ client: payClient })).toThrow(PaymosConfigurationError);
    expect(() => PaymosServiceMixin({ payoutClient })).toThrow(PaymosConfigurationError);

    // 2. Runtime settings.paymos Merchant API credentials without authorize throws PaymosConfigurationError in initializeServiceState
    const brokerSettingsFail = await startBroker();
    expect(() =>
      brokerSettingsFail.createService({
        name: "paymosSettingsNoAuth",
        mixins: [PaymosServiceMixin()],
        settings: {
          paymos: {
            apiKey: "pk_test_settings_noauth",
            apiSecret: "sk_test_settings_noauth",
          },
        },
      }),
    ).toThrow(PaymosConfigurationError);

    // 3. Webhook-only service without authorize allows HMAC-verified processWebhook,
    //    while failing closed 403 PAYMOS_FORBIDDEN on all Merchant API actions without calling fetch
    let upstreamCalls = 0;
    const broker = await startBroker();
    broker.createService({
      name: "paymosWebhookOnly",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_only_class1",
          webhookNowSeconds: () => 1700000000,
          fetch: async () => {
            upstreamCalls += 1;
            return jsonResp({ server_time: 1700000000 });
          },
        }),
      ],
    });
    broker.createService({
      name: "paymosAlwaysDeny",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_deny",
          apiSecret: "sk_test_deny",
          webhookSecret: "whsec_deny_class1",
          webhookNowSeconds: () => 1700000000,
          authorize: () => false,
          fetch: async () => {
            upstreamCalls += 1;
            return jsonResp({ invoice_id: "inv_never" });
          },
        }),
      ],
    });
    await broker.start();

    // Webhook-only processWebhook succeeds via HMAC-SHA256
    const whBody = JSON.stringify({
      event_id: "evt_wh_only_c1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_wh_c1" },
    });
    const whSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_only_class1",
      timestamp: 1700000000,
      rawBody: whBody,
    });
    const whRes = (await broker.call("paymosWebhookOnly.processWebhook", {
      rawBody: whBody,
      signatureHeader: whSig,
    })) as ProcessWebhookResult;
    expect(whRes.received).toBe(true);

    // Webhook-only service fails closed 403 PAYMOS_FORBIDDEN on all non-webhook actions
    for (const [action, params] of [
      ["paymosWebhookOnly.getInvoice", { invoice_id: "inv_1" }],
      ["paymosWebhookOnly.getBalances", {}],
      ["paymosWebhookOnly.getServerTime", {}],
    ] as const) {
      const err = (await broker
        .call(action, params)
        .catch((e: unknown) => e)) as PaymosMoleculerError;
      expect(err).toBeInstanceOf(PaymosMoleculerError);
      expect(err.code).toBe(403);
      expect(err.type).toBe("PAYMOS_FORBIDDEN");
    }

    // Explicit authorize: () => false fails closed 403 PAYMOS_FORBIDDEN on both Merchant API and processWebhook
    const deniedInvoice = (await broker
      .call("paymosAlwaysDeny.getInvoice", { invoice_id: "inv_1" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(deniedInvoice).toBeInstanceOf(PaymosMoleculerError);
    expect(deniedInvoice.code).toBe(403);
    expect(deniedInvoice.type).toBe("PAYMOS_FORBIDDEN");

    const denySig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_deny_class1",
      timestamp: 1700000000,
      rawBody: whBody,
    });
    const deniedWebhook = (await broker
      .call("paymosAlwaysDeny.processWebhook", { rawBody: whBody, signatureHeader: denySig })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(deniedWebhook).toBeInstanceOf(PaymosMoleculerError);
    expect(deniedWebhook.code).toBe(403);
    expect(deniedWebhook.type).toBe("PAYMOS_FORBIDDEN");

    expect(upstreamCalls).toBe(0);
  });
});
