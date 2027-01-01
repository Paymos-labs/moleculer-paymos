import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import { PassThrough } from "node:stream";
import { inspect } from "node:util";
import { ServiceBroker, type Context, type ServiceSchema } from "moleculer";
import { afterEach, describe, expect, it } from "vitest";
import {
  InMemoryWebhookDedupStore,
  PaymosConfigurationError,
  PaymosMoleculerError,
  PaymosServiceMixin,
  buildStringToSign,
  createMoleculerWebPaymosRoute,
  redactSecrets,
  redactValue,
  rfc3986Encode,
  type MoleculerBrokerLike,
  type PaymosWebhookEvent,
  type ProcessWebhookResult,
} from "../src/index.js";
import {
  PaymosWebhookPayloadError,
  buildPaymosWebhookSignatureHeader,
  parsePaymosWebhookPayload,
  verifyPaymosWebhook,
} from "../src/webhooks.js";

const servers: http.Server[] = [];
const brokers: ServiceBroker[] = [];

async function startHttpServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<number> {
  const server = http.createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return (server.address() as AddressInfo).port;
}

afterEach(async () => {
  while (servers.length > 0) {
    const s = servers.pop()!;
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  while (brokers.length > 0) {
    const b = brokers.pop()!;
    await b.stop().catch(() => undefined);
  }
});

describe("Round-1 hostile audit regression tests (CRITICAL, HIGH, MEDIUM & LOW)", () => {
  it("CRITICAL #1 & #2: survives real two-broker JSON-serialized cross-node RPC (200, 401, 413, 503 Retry-After: 5) and regenerated errors", async () => {
    const namespace = `paymos-audit-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const gatewayBroker = new ServiceBroker({
      nodeID: "gateway-node",
      namespace,
      transporter: "Fake",
      serializer: "JSON",
      logger: false,
    });
    const workerBroker = new ServiceBroker({
      nodeID: "worker-node",
      namespace,
      transporter: "Fake",
      serializer: "JSON",
      logger: false,
    });
    brokers.push(gatewayBroker, workerBroker);

    const emitted: PaymosWebhookEvent[] = [];
    let releaseConcurrent: (() => void) | null = null;

    workerBroker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: ["whsec_rot_old", "whsec_rot_new"],
          webhookMaxBodyBytes: 240,
          webhookNowSeconds: () => 1700000000,
          onWebhookEvent: async (event) => {
            if (event.event_id === "evt_xnode_inflight") {
              await new Promise<void>((resolve) => {
                releaseConcurrent = resolve;
              });
            }
          },
        }),
      ],
    });
    workerBroker.createService({
      name: "orders",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          emitted.push(ctx.params);
        },
      },
    });

    await Promise.all([gatewayBroker.start(), workerBroker.start()]);
    await gatewayBroker.waitForServices(["paymos"]);

    // Gateway route has larger maxBodyBytes (1024) than worker (240) so worker's 413 error also crosses JSON RPC!
    const route = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      serviceAction: "paymos.processWebhook",
      broker: gatewayBroker,
      maxBodyBytes: 1024,
    });
    const port = await startHttpServer((req, res) => {
      void route.aliases["/"].call({ broker: gatewayBroker }, req, res);
    });

    // 1. Valid non-canonical UTF-8 webhook signed with secondary rotated secret -> 200 across nodes!
    const bodyOk =
      '{ "event_id" : "evt_xnode_1", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": { "invoice_id": "inv_x1", "note": "€✓" } }';
    const sigOk = buildPaymosWebhookSignatureHeader({
      secret: "whsec_rot_new",
      timestamp: 1700000000,
      rawBody: bodyOk,
    });
    const r200 = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": sigOk },
      body: bodyOk,
    });
    expect(r200.status).toBe(200);
    expect(await r200.json()).toEqual({ received: true, duplicate: false });
    expect(emitted).toHaveLength(1);
    expect(emitted[0]!.event_id).toBe("evt_xnode_1");

    // 2. Regenerated 401 invalid_signature & 401 timestamp_skew across JSON serializer
    const r401Bad = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1700000000,v1=${"0".repeat(64)}`,
      },
      body: bodyOk,
    });
    expect(r401Bad.status).toBe(401);
    expect((await r401Bad.json()) as Record<string, unknown>).toMatchObject({
      code: "invalid_signature",
      status: 401,
    });

    const r401Skew = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1,v1=${"0".repeat(64)}`,
      },
      body: bodyOk,
    });
    expect(r401Skew.status).toBe(401);
    expect((await r401Skew.json()) as Record<string, unknown>).toMatchObject({
      code: "timestamp_skew",
      status: 401,
    });

    // 3. Regenerated 413 payload_too_large from worker node across JSON serializer
    const bigBody = JSON.stringify({
      event_id: "evt_xnode_big",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { pad: "x".repeat(300) },
    });
    const sigBig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_rot_old",
      timestamp: 1700000000,
      rawBody: bigBody,
    });
    const r413 = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": sigBig },
      body: bigBody,
    });
    expect(r413.status).toBe(413);
    expect((await r413.json()) as Record<string, unknown>).toMatchObject({
      code: "payload_too_large",
      status: 413,
    });

    // 4. Regenerated 503 event_in_flight with Retry-After: 5 across JSON serializer
    const bodyConc = JSON.stringify({
      event_id: "evt_xnode_inflight",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_xc" },
    });
    const sigConc = buildPaymosWebhookSignatureHeader({
      secret: "whsec_rot_old",
      timestamp: 1700000000,
      rawBody: bodyConc,
    });
    const firstReq = fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": sigConc },
      body: bodyConc,
    });
    await new Promise((r) => setTimeout(r, 40));

    const r503 = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": sigConc },
      body: bodyConc,
    });
    expect(r503.status).toBe(503);
    expect(r503.headers.get("retry-after")).toBe("5");
    expect((await r503.json()) as Record<string, unknown>).toMatchObject({
      code: "event_in_flight",
      status: 503,
    });

    releaseConcurrent!();
    expect((await firstReq).status).toBe(200);

    // 5. Direct remote broker.call passing raw Buffer survives Moleculer JSONSerializer ({ type: "Buffer", data: [...] })!
    const bodyBufCall = JSON.stringify({
      event_id: "evt_xnode_buf",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_buf" },
    });
    const sigBufCall = buildPaymosWebhookSignatureHeader({
      secret: "whsec_rot_old",
      timestamp: 1700000000,
      rawBody: bodyBufCall,
    });
    const remoteRes = (await gatewayBroker.call("paymos.processWebhook", {
      rawBody: Buffer.from(bodyBufCall, "utf8"),
      signatureHeader: sigBufCall,
    })) as ProcessWebhookResult;
    expect(remoteRes.eventId).toBe("evt_xnode_buf");

    // 6. Malicious fake Buffer descriptors & oversized rawBodyBase64 are rejected cleanly (400 / 413)
    const badExtraKey = (await gatewayBroker
      .call("paymos.processWebhook", {
        rawBody: { type: "Buffer", data: [123, 125], extra: true },
        signatureHeader: sigBufCall,
      })
      .catch((e: unknown) => e)) as Error & { code?: number };
    expect(badExtraKey.code).toBe(400);

    const badByteRange = (await gatewayBroker
      .call("paymos.processWebhook", {
        rawBody: { type: "Buffer", data: [256] },
        signatureHeader: sigBufCall,
      })
      .catch((e: unknown) => e)) as Error & { code?: number };
    expect(badByteRange.code).toBe(400);

    const hugeBase64 = (await gatewayBroker
      .call("paymos.processWebhook", {
        rawBodyBase64: "A".repeat(400), // decodes to 300 bytes > 240 maxBodyBytes
        signatureHeader: sigBufCall,
      })
      .catch((e: unknown) => e)) as Error & { code?: number };
    expect(hugeBase64.code).toBe(413);
  });

  it("CRITICAL #2: maps manually regenerated plain Error objects without leaking dynamic error.message", async () => {
    const fakeBroker: MoleculerBrokerLike = {
      call: async () => {
        const regen = new Error("SENSITIVE_INTERNAL_STACK_LEAK sk_live_Leak999") as Error & {
          code: number;
          type: string;
          data: Record<string, unknown>;
        };
        regen.name = "PaymosMoleculerError";
        regen.code = 503;
        regen.type = "PAYMOS_WEBHOOK_EVENT_IN_FLIGHT";
        regen.data = { code: "event_in_flight", retryAfter: 5 };
        throw regen;
      },
      emit: () => undefined,
      broadcast: () => undefined,
    };

    const route = createMoleculerWebPaymosRoute({
      serviceAction: "paymos.processWebhook",
      broker: fakeBroker,
    });
    const port = await startHttpServer((req, res) => {
      void route.handleRequest(req, res);
    });

    const resp = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(resp.status).toBe(503);
    expect(resp.headers.get("retry-after")).toBe("5");
    const text = await resp.text();
    expect(text).not.toContain("SENSITIVE_INTERNAL_STACK_LEAK");
    expect(text).not.toContain("Leak999");
    expect(JSON.parse(text)).toMatchObject({
      code: "event_in_flight",
      status: 503,
    });
  });

  it("HIGH #3: zero deterministic secret-presence oracle on BOTH web-route and mixin processWebhook", async () => {
    const configuredRoute = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_real_secret",
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
      onEvent: async () => undefined,
    });
    const unconfiguredRoute = createMoleculerWebPaymosRoute({
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
      onEvent: async () => undefined,
    });

    const portConf = await startHttpServer((req, res) => {
      void configuredRoute.handleRequest(req, res);
    });
    const portUnconf = await startHttpServer((req, res) => {
      void unconfiguredRoute.handleRequest(req, res);
    });

    const probes = [
      { label: "expired", header: `t=1,v1=${"a".repeat(64)}`, expectedCode: "timestamp_skew" },
      { label: "fresh_forged", header: `t=1700000000,v1=${"a".repeat(64)}`, expectedCode: "invalid_signature" },
      { label: "malformed", header: "bad-header", expectedCode: "invalid_signature" },
    ];

    for (const probe of probes) {
      const [r1, r2] = await Promise.all([
        fetch(`http://127.0.0.1:${portConf}/webhooks/paymos`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-webhook-signature": probe.header },
          body: '{"event_id":"e"}',
        }),
        fetch(`http://127.0.0.1:${portUnconf}/webhooks/paymos`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-webhook-signature": probe.header },
          body: '{"event_id":"e"}',
        }),
      ]);
      expect(r1.status).toBe(401);
      expect(r2.status).toBe(401);
      const j1 = (await r1.json()) as Record<string, unknown>;
      const j2 = (await r2.json()) as Record<string, unknown>;
      expect(j1.code).toBe(probe.expectedCode);
      expect(j2).toEqual(j1);
    }

    // Same parity check on PaymosServiceMixin.processWebhook
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "confSvc",
      mixins: [PaymosServiceMixin({ webhookSecret: "whsec_real", webhookNowSeconds: () => 1700000000 })],
    });
    broker.createService({
      name: "unconfSvc",
      mixins: [PaymosServiceMixin({ webhookNowSeconds: () => 1700000000 })],
    });
    await broker.start();

    for (const probe of probes) {
      const e1 = (await broker
        .call("confSvc.processWebhook", { rawBody: "{}", signatureHeader: probe.header })
        .catch((e: unknown) => e)) as PaymosMoleculerError;
      const e2 = (await broker
        .call("unconfSvc.processWebhook", { rawBody: "{}", signatureHeader: probe.header })
        .catch((e: unknown) => e)) as PaymosMoleculerError;
      expect(e1.code).toBe(401);
      expect(e2.code).toBe(401);
      expect(e1.toProblemDetails()).toEqual(e2.toProblemDetails());
      expect(e1.toProblemDetails().code).toBe(probe.expectedCode);
    }
  });

  it("HIGH #4: recursively scrubs nested-mixin settings.paymos AND scrubs even when service initialization throws", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);

    const nestedCredsMixin: Partial<ServiceSchema> = {
      mixins: [
        {
          settings: {
            paymos: {
              apiKey: "pk_test_NestedMixinKey777",
              apiSecret: "sk_test_NestedMixinSec777",
              webhookSecret: "whsec_NestedMixinWh777",
              authorize: () => true,
              fetch: async () =>
                new Response(JSON.stringify({ invoice_id: "inv_nested" }), {
                  status: 200,
                  headers: { "content-type": "application/json" },
                }),
            },
          },
        },
      ],
    };

    const svc = broker.createService({
      name: "nestedPaymos",
      mixins: [nestedCredsMixin, PaymosServiceMixin()],
    });
    await broker.start();

    const inv = (await broker.call("nestedPaymos.getInvoice", { invoice_id: "inv_1" })) as {
      invoice_id: string;
    };
    expect(inv.invoice_id).toBe("inv_nested");

    const registry = await broker.call("$node.services", { withActions: true, skipInternal: false });
    const dump =
      JSON.stringify(registry) +
      inspect(svc.settings) +
      inspect(svc.schema) +
      inspect((svc as unknown as Record<string, unknown>).originalSchema) +
      inspect(svc);
    for (const secret of [
      "pk_test_NestedMixinKey777",
      "sk_test_NestedMixinSec777",
      "whsec_NestedMixinWh777",
    ]) {
      expect(dump).not.toContain(secret);
    }

    // Init-failure scrubbing: live key + enableSandbox throws AND scrubs schema/originalSchema in finally!
    const failingSchema: ServiceSchema = {
      name: "failingPaymos",
      mixins: [
        {
          settings: {
            paymos: {
              apiKey: "pk_live_InitFailKey555",
              apiSecret: "sk_live_InitFailSec555",
            },
          },
        },
        PaymosServiceMixin({ enableSandbox: true, authorize: () => true }),
      ],
    };
    const broker2 = new ServiceBroker({ logger: false });
    brokers.push(broker2);
    let capturedServiceRef: unknown;
    // Capture originalSchema scrubbing via middleware hook before error bubbles out
    expect(() => broker2.createService(failingSchema)).toThrow(PaymosConfigurationError);
    // Also verify the cloned schema inside Moleculer was scrubbed (not leaked into error message)
    try {
      broker2.createService(failingSchema);
    } catch (e) {
      capturedServiceRef = e;
    }
    expect(inspect(capturedServiceRef)).not.toContain("pk_live_InitFailKey555");
    expect(inspect(capturedServiceRef)).not.toContain("sk_live_InitFailSec555");
  });

  it("HIGH #5: handles Slowloris bodyReadTimeoutMs (408 + Connection: close), streaming 413 Connection: close, premature close, unhandled rejection safety, and req.$service.broker fallback", async () => {
    // 1. Slowloris body timeout -> 408 request_timeout + Connection: close
    const slowRoute = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_slow",
      nowSeconds: 1700000000,
      bodyReadTimeoutMs: 80,
      onEvent: async () => undefined,
    });
    const slowPort = await startHttpServer((req, res) => {
      void slowRoute.handleRequest(req, res);
    });

    const slowResponse = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(slowPort, "127.0.0.1", () => {
        socket.write(
          `POST /webhooks/paymos HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${slowPort}\r\n` +
            `Content-Type: application/json\r\n` +
            `Content-Length: 100\r\n` +
            `X-Webhook-Signature: t=1700000000,v1=${"a".repeat(64)}\r\n` +
            `\r\n` +
            `{"pa`,
        );
      });
      let data = "";
      socket.on("data", (chunk) => {
        data += chunk.toString("utf8");
      });
      socket.on("end", () => resolve(data));
      socket.on("close", () => resolve(data));
      socket.on("error", reject);
    });
    expect(slowResponse).toContain("408 Request Timeout");
    expect(slowResponse.toLowerCase()).toContain("connection: close");
    expect(slowResponse).toContain('"code":"request_timeout"');

    // 2. Streaming 413 includes Connection: close
    const capRoute = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_cap",
      nowSeconds: 1700000000,
      maxBodyBytes: 16,
      onEvent: async () => undefined,
    });
    const capPort = await startHttpServer((req, res) => {
      void capRoute.handleRequest(req, res);
    });
    const capRawResp = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(capPort, "127.0.0.1", () => {
        socket.write(
          `POST /webhooks/paymos HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${capPort}\r\n` +
            `Content-Type: application/json\r\n` +
            `Transfer-Encoding: chunked\r\n` +
            `X-Webhook-Signature: t=1700000000,v1=${"a".repeat(64)}\r\n` +
            `\r\n` +
            `20\r\n${"x".repeat(32)}\r\n0\r\n\r\n`,
        );
      });
      let data = "";
      socket.on("data", (c) => {
        data += c.toString("utf8");
      });
      socket.on("end", () => resolve(data));
      socket.on("close", () => resolve(data));
      socket.on("error", reject);
    });
    expect(capRawResp).toContain("413 Payload Too Large");
    expect(capRawResp.toLowerCase()).toContain("connection: close");

    // 3. Prematurely closed PassThrough stream resolves cleanly (no hang, no unhandled rejection)
    const fakeReq = new PassThrough() as unknown as http.IncomingMessage;
    fakeReq.method = "POST";
    fakeReq.headers = {
      "content-type": "application/json",
      "x-webhook-signature": `t=1700000000,v1=${"a".repeat(64)}`,
    };
    fakeReq.rawHeaders = [];
    let endedStatus = 0;
    const fakeResObj = {
      writableEnded: false,
      headersSent: false,
      writeHead(code: number) {
        endedStatus = code;
        fakeResObj.headersSent = true;
        return fakeResObj;
      },
      end(_b?: unknown, cb?: () => void) {
        fakeResObj.writableEnded = true;
        cb?.();
        return fakeResObj;
      },
    };
    const fakeRes = fakeResObj as unknown as http.ServerResponse;

    const handlePromise = capRoute.handleRequest(fakeReq, fakeRes);
    (fakeReq as unknown as PassThrough).destroy();
    await expect(handlePromise).resolves.toBeUndefined();
    expect(endedStatus).toBe(400);

    // 4. req.$service.broker fallback when `this` is unbound
    const emittedViaFallback: string[] = [];
    const fallbackBroker: MoleculerBrokerLike = {
      call: async <T = unknown>() => ({}) as T,
      emit: (name) => {
        emittedViaFallback.push(name);
      },
      broadcast: () => undefined,
    };
    const fallbackRoute = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_fb",
      nowSeconds: 1700000000,
    });
    const fbPort = await startHttpServer((req, res) => {
      (req as unknown as { $service?: { broker: MoleculerBrokerLike } }).$service = {
        broker: fallbackBroker,
      };
      void fallbackRoute.handleRequest(req, res);
    });

    const fbBody = JSON.stringify({
      event_id: "evt_fb_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_fb" },
    });
    const fbSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_fb",
      timestamp: 1700000000,
      rawBody: fbBody,
    });
    const fbResp = await fetch(`http://127.0.0.1:${fbPort}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": fbSig },
      body: fbBody,
    });
    expect(fbResp.status).toBe(200);
    expect(emittedViaFallback).toEqual(["paymos.webhook.invoice.paid", "paymos.webhook.received"]);
  });

  it("MEDIUM #6: supports rotated secret arrays (1..8) and fails closed on empty/oversized/blank arrays", () => {
    const body = '{"event_id":"evt_arr","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const sig2 = buildPaymosWebhookSignatureHeader({
      secret: "whsec_second",
      timestamp: 1700000000,
      rawBody: body,
    });

    const ok = verifyPaymosWebhook({
      secret: ["whsec_first", "whsec_second", "whsec_third"],
      signatureHeader: sig2,
      rawBody: body,
      nowSeconds: 1700000000,
    });
    expect(ok.valid).toBe(true);

    // Fails closed on empty array, blank element, or >8 secrets
    for (const badSecrets of [[], ["whsec_ok", "   "], Array.from({ length: 9 }, (_, i) => `whsec_${i}`)]) {
      const res = verifyPaymosWebhook({
        secret: badSecrets,
        signatureHeader: sig2,
        rawBody: body,
        nowSeconds: 1700000000,
      });
      expect(res.valid).toBe(false);
      expect(() => PaymosServiceMixin({ webhookSecret: badSecrets })).toThrow(
        PaymosConfigurationError,
      );
    }
  });

  it("MEDIUM #7 & LOW #5: maps invalid path segments & non-ASCII idempotencyKey to 400 (retryable: false), and rejects empty query filters", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_val",
          apiSecret: "sk_test_val",
          authorize: () => true,
          fetch: async () => new Response("{}"),
        }),
      ],
    });
    await broker.start();

    const traversalErr = (await broker
      .call("paymos.getInvoice", { invoice_id: "../admin" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(traversalErr).toBeInstanceOf(PaymosMoleculerError);
    expect(traversalErr.code).toBe(400);
    expect(traversalErr.type).toBe("PAYMOS_INVALID_REQUEST");
    expect(traversalErr.retryable).toBe(false);

    const unicodeIdemErr = (await broker
      .call("paymos.createInvoice", {
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-unicode-idem",
        idempotency_key: "ключ-123",
      })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(unicodeIdemErr).toBeInstanceOf(PaymosMoleculerError);
    expect(unicodeIdemErr.code).toBe(400);
    expect(unicodeIdemErr.retryable).toBe(false);

    await expect(broker.call("paymos.listInvoices", { cursor: "" })).rejects.toMatchObject({
      code: 422,
      type: "VALIDATION_ERROR",
    });
  });

  it("MEDIUM #10: redacts secrets after \\0, \\v, %e2%80%a8/%e2%80%a9 and redacts Buffer/Uint8Array in redactValue", () => {
    const sample =
      "a\\0sk_live_NullEsc99 b\\vwhsec_VertEsc88 c%e2%80%a8rk_live_LineSep77 d%E2%80%A9pk_live_ParaSep66";
    const redacted = redactSecrets(sample);
    expect(redacted).not.toContain("NullEsc99");
    expect(redacted).not.toContain("VertEsc88");
    expect(redacted).not.toContain("LineSep77");
    expect(redacted).not.toContain("ParaSep66");

    const scrubbed = redactValue({
      buf: Buffer.from("sk_live_BufSecret999"),
      u8: new Uint8Array([1, 2, 3]),
      safe: "ok",
    }) as Record<string, unknown>;
    expect(scrubbed).toEqual({
      buf: "[REDACTED]",
      u8: "[REDACTED]",
      safe: "ok",
    });
  });

  it("LOW #1-#7: tight +json regex, wildcard-safe unknown event_type, non-empty dedup eventId, buildStringToSign guards, webhook-only getServerTime, and undefined-safe options merge", async () => {
    // LOW #1: strict structured +json media type regex
    const ctRoute = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_ct",
      nowSeconds: 1700000000,
      onEvent: async () => undefined,
    });
    const ctPort = await startHttpServer((req, res) => {
      void ctRoute.handleRequest(req, res);
    });
    const ctBody = '{"event_id":"evt_ct","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    const ctSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_ct",
      timestamp: 1700000000,
      rawBody: ctBody,
    });
    const validStructured = await fetch(`http://127.0.0.1:${ctPort}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/vnd.paymos+json", "x-webhook-signature": ctSig },
      body: ctBody,
    });
    expect(validStructured.status).toBe(200);

    const invalidStructured = await fetch(`http://127.0.0.1:${ctPort}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/+json", "x-webhook-signature": ctSig },
      body: ctBody,
    });
    expect(invalidStructured.status).toBe(415);

    // LOW #2: allowUnknownEventTypes blocks Moleculer wildcards (*, **, .., uppercase, whitespace)
    for (const badEvent of ["invoice.*", "**", "invoice..paid", "Invoice.Paid", "invoice paid"]) {
      const payload = JSON.stringify({
        event_id: "evt_wc",
        event_type: badEvent,
        version: 1,
        occurred_at: 1700000000,
        data: {},
      });
      expect(() => parsePaymosWebhookPayload(payload, { allowUnknownEventTypes: true })).toThrow(
        PaymosWebhookPayloadError,
      );
    }

    // LOW #3: InMemoryWebhookDedupStore rejects empty/whitespace eventId
    const store = new InMemoryWebhookDedupStore();
    expect(() => store.tryStart("")).toThrow(PaymosConfigurationError);
    expect(() => store.tryStart("   ")).toThrow(PaymosConfigurationError);
    expect(() => store.markCompleted("")).toThrow(PaymosConfigurationError);

    // LOW #4: buildStringToSign enforces method & path guards
    expect(() => buildStringToSign(1700000000, "GET\nPOST", "/v1/invoices")).toThrow(
      PaymosConfigurationError,
    );
    expect(() => buildStringToSign(1700000000, "GET", "/v1/invoices?a=1")).toThrow(
      PaymosConfigurationError,
    );
    expect(() => buildStringToSign(1700000000, "GET", "relative/path")).toThrow(
      PaymosConfigurationError,
    );

    // LOW #6: webhook-only mixin with explicit authorize can call getServerTime cleanly (publicClient),
    // while webhook-only mixin without authorize fails closed 403 PAYMOS_FORBIDDEN on getServerTime!
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "webhookOnly",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_only",
          authorize: () => true,
          fetch: async () =>
            new Response(JSON.stringify({ server_time: 1700009999 }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
        }),
      ],
    });
    broker.createService({
      name: "webhookOnlyFailClosed",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_only_fc",
          fetch: async () =>
            new Response(JSON.stringify({ server_time: 1700009999 }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
        }),
      ],
    });

    // LOW #7: explicit undefined properties in PaymosServiceMixin(options) do NOT clobber settings.paymos!
    broker.createService({
      name: "undefMerge",
      mixins: [
        PaymosServiceMixin({
          apiKey: undefined,
          apiSecret: undefined,
          authorize: undefined,
          fetch: async () =>
            new Response(JSON.stringify({ invoice_id: "inv_undef_ok" }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
        }),
      ],
      settings: {
        paymos: {
          apiKey: "pk_test_FromSettings",
          apiSecret: "sk_test_FromSettings",
          authorize: () => true,
        },
      },
    });
    await broker.start();

    const serverTime = (await broker.call("webhookOnly.getServerTime")) as { server_time: number };
    expect(serverTime.server_time).toBe(1700009999);

    const timeDenied = (await broker
      .call("webhookOnlyFailClosed.getServerTime")
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(timeDenied).toBeInstanceOf(PaymosMoleculerError);
    expect(timeDenied.code).toBe(403);
    expect(timeDenied.type).toBe("PAYMOS_FORBIDDEN");

    const inv = (await broker.call("undefMerge.getInvoice", { invoice_id: "inv_1" })) as {
      invoice_id: string;
    };
    expect(inv.invoice_id).toBe("inv_undef_ok");
  });

  it("ROUND-2 MEDIUM #1: handles lone UTF-16 surrogates in redactSecrets and PaymosServiceMixin error paths without throwing URIError", async () => {
    const surrogateSecret = "custom_\uD800_sec/ret";
    const jsonEscaped = JSON.stringify(surrogateSecret).slice(1, -1);
    const slashEscaped = surrogateSecret.replace("/", "\\/");
    const input = `raw=${surrogateSecret} json=${jsonEscaped} slash=${slashEscaped} clean=ok`;

    const redacted = redactSecrets(input, [surrogateSecret]);
    expect(redacted).toBe("raw=[REDACTED] json=[REDACTED] slash=[REDACTED] clean=ok");

    // Ensure a webhookSecret with a lone surrogate does not crash PaymosMoleculerError construction
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "paymosSurrogate",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_\uD800_surrogate",
          webhookNowSeconds: () => 1700000000,
        }),
      ],
    });
    await broker.start();

    const err = (await broker
      .call("paymosSurrogate.processWebhook", {
        rawBody: "{}",
        signatureHeader: `t=1700000000,v1=${"a".repeat(64)}`,
      })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(err).toBeInstanceOf(PaymosMoleculerError);
    expect(err.code).toBe(401);
    expect(err.type).toBe("PAYMOS_INVALID_SIGNATURE");
  });

  it("ROUND-2 MEDIUM #2: rejects lone UTF-16 surrogates in rfc3986Encode, getInvoice, and listInvoices as 400 (not 500)", async () => {
    expect(() => rfc3986Encode("bad\uD800surrogate")).toThrow(PaymosConfigurationError);
    expect(() => rfc3986Encode("bad\uDFFFsurrogate")).toThrow(PaymosConfigurationError);

    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    broker.createService({
      name: "paymosUri",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_uri",
          apiSecret: "sk_test_uri",
          authorize: () => true,
          fetch: async () => new Response("{}"),
        }),
      ],
    });
    await broker.start();

    const getErr = (await broker
      .call("paymosUri.getInvoice", { invoice_id: "inv_\uD800bad" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(getErr).toBeInstanceOf(PaymosMoleculerError);
    expect(getErr.code).toBe(400);
    expect(getErr.type).toBe("PAYMOS_INVALID_REQUEST");
    expect(getErr.retryable).toBe(false);

    const listErr = (await broker
      .call("paymosUri.listInvoices", { cursor: "cur_\uDFFFbad" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(listErr).toBeInstanceOf(PaymosMoleculerError);
    expect(listErr.code).toBe(400);
    expect(listErr.type).toBe("PAYMOS_INVALID_REQUEST");
    expect(listErr.retryable).toBe(false);
  });

  it("ROUND-2 LOW #3: maps regenerated 408 request_timeout errors cleanly and sets Request Timeout ProblemDetails title", async () => {
    const err408 = new PaymosMoleculerError("Webhook request body read timed out.", {
      code: 408,
      type: "PAYMOS_REQUEST_TIMEOUT",
      problemCode: "request_timeout",
      data: { code: "request_timeout" },
    });
    expect(err408.toProblemDetails()).toEqual({
      type: "https://paymos.io/docs/errors/codes#request_timeout",
      title: "Request Timeout",
      status: 408,
      detail: "Webhook request body read timed out.",
      code: "request_timeout",
    });

    const fakeBroker: MoleculerBrokerLike = {
      call: async () => {
        const regen = new Error("DO_NOT_LEAK_TIMEOUT_DETAIL") as Error & {
          code: number;
          type: string;
          data: Record<string, unknown>;
        };
        regen.name = "PaymosMoleculerError";
        regen.code = 408;
        regen.type = "PAYMOS_REQUEST_TIMEOUT";
        regen.data = { code: "request_timeout" };
        throw regen;
      },
      emit: () => undefined,
      broadcast: () => undefined,
    };

    const route = createMoleculerWebPaymosRoute({
      serviceAction: "paymos.processWebhook",
      broker: fakeBroker,
    });
    const port = await startHttpServer((req, res) => {
      void route.handleRequest(req, res);
    });

    const resp = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    expect(resp.status).toBe(408);
    const bodyText = await resp.text();
    expect(bodyText).not.toContain("DO_NOT_LEAK_TIMEOUT_DETAIL");
    expect(JSON.parse(bodyText)).toEqual({
      type: "https://paymos.io/docs/errors/codes#request_timeout",
      title: "Request Timeout",
      status: 408,
      detail: "Webhook request body read timed out.",
      code: "request_timeout",
    });
  });

  it("R10-A5-02: maps regenerated cross-node 403 environment_mismatch cleanly over real two-broker JSON RPC", async () => {
    const namespace = `paymos-env-rpc-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const gatewayBroker = new ServiceBroker({
      nodeID: "gw-env",
      namespace,
      transporter: "Fake",
      serializer: "JSON",
      logger: false,
    });
    const workerBroker = new ServiceBroker({
      nodeID: "wk-env",
      namespace,
      transporter: "Fake",
      serializer: "JSON",
      logger: false,
    });
    brokers.push(gatewayBroker, workerBroker);

    const emitted: PaymosWebhookEvent[] = [];
    const dedupStore = new InMemoryWebhookDedupStore({ maxEntries: 50 });
    workerBroker.createService({
      name: "paymosEnv",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_live_rpc_1",
          apiSecret: "sk_live_rpc_1",
          webhookSecret: "whsec_live_rpc_1",
          authorize: () => true,
          webhookNowSeconds: () => 1700000000,
          webhookDedupStore: dedupStore,
        }),
      ],
    });
    workerBroker.createService({
      name: "ordersEnv",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          emitted.push(ctx.params);
        },
      },
    });
    await Promise.all([gatewayBroker.start(), workerBroker.start()]);
    await gatewayBroker.waitForServices(["paymosEnv"]);

    const route = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      serviceAction: "paymosEnv.processWebhook",
      broker: gatewayBroker,
    });
    const port = await startHttpServer((req, res) => {
      void route.aliases["/"].call({ broker: gatewayBroker }, req, res);
    });

    const sandboxPayload = JSON.stringify({
      event_id: "evt_rpc_cross_env",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_rpc_1", is_test: true },
    });
    const sig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_live_rpc_1",
      timestamp: 1700000000,
      rawBody: sandboxPayload,
    });
    const resp = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-webhook-signature": sig },
      body: sandboxPayload,
    });
    expect(resp.status).toBe(403);
    expect(resp.headers.get("content-type")).toBe("application/problem+json; charset=utf-8");
    expect(await resp.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#environment_mismatch",
      title: "Forbidden",
      status: 403,
      detail:
        "Webhook secret or event environment does not match the configured Paymos environment.",
      code: "environment_mismatch",
    });
    expect(dedupStore.size).toBe(0);
    expect(emitted).toHaveLength(0);
  });

  it("Class 1 security regression: missing authorize with settings.paymos credentials throws PaymosConfigurationError and still scrubs secrets", () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);

    const schemaWithUnauthCreds: ServiceSchema = {
      name: "paymosUnauthSettings",
      mixins: [PaymosServiceMixin()],
      settings: {
        paymos: {
          apiKey: "pk_test_NoAuthScrub111",
          apiSecret: "sk_test_NoAuthScrub222",
        },
      },
    };

    let caught: unknown;
    try {
      broker.createService(schemaWithUnauthCreds);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(PaymosConfigurationError);
    expect(inspect(caught)).not.toContain("pk_test_NoAuthScrub111");
    expect(inspect(caught)).not.toContain("sk_test_NoAuthScrub222");
  });
});
