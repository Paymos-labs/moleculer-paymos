import http from "node:http";
import type { AddressInfo } from "node:net";
import { ServiceBroker, type Context } from "moleculer";
import { afterEach, describe, expect, it } from "vitest";
import {
  InMemoryWebhookDedupStore,
  PaymosConfigurationError,
  PaymosMoleculerError,
  PaymosServiceMixin,
  createMoleculerWebPaymosRoute,
  type MoleculerWebPaymosRoute,
  type PaymosWebhookEvent,
} from "../src/index.js";
import { buildPaymosWebhookSignatureHeader } from "../src/webhooks.js";

interface HttpTestResponse {
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
  readonly json: Record<string, unknown>;
}

const servers: http.Server[] = [];
const brokers: ServiceBroker[] = [];

async function startRouteServer(
  route: MoleculerWebPaymosRoute,
  broker?: ServiceBroker,
): Promise<number> {
  const server = http.createServer((req, res) => {
    void route.aliases["/"].call(broker ? { broker } : undefined, req, res);
  });
  servers.push(server);
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return (server.address() as AddressInfo).port;
}

function sendRawHttp(
  port: number,
  options: {
    method?: string;
    path?: string;
    headers?: Record<string, string | string[]>;
    body?: Buffer | string;
    chunked?: boolean;
  },
): Promise<HttpTestResponse> {
  return new Promise((resolve, reject) => {
    const bodyBuf =
      options.body === undefined
        ? Buffer.alloc(0)
        : Buffer.isBuffer(options.body)
          ? options.body
          : Buffer.from(options.body, "utf8");

    const headers: Record<string, string | string[]> = { ...options.headers };
    if (!options.chunked && headers["content-length"] === undefined && headers["Content-Length"] === undefined) {
      headers["content-length"] = String(bodyBuf.byteLength);
    }
    if (options.chunked) {
      headers["transfer-encoding"] = "chunked";
    }

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method: options.method ?? "POST",
        path: options.path ?? "/webhooks/paymos",
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: Record<string, unknown> = {};
          try {
            parsed = JSON.parse(text) as Record<string, unknown>;
          } catch {
            // Keep empty object if non-JSON
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: text,
            json: parsed,
          });
        });
      },
    );

    req.on("error", reject);

    if (options.chunked && bodyBuf.byteLength > 0) {
      const mid = Math.max(1, Math.floor(bodyBuf.byteLength / 2));
      req.write(bodyBuf.subarray(0, mid));
      req.write(bodyBuf.subarray(mid));
      req.end();
    } else if (bodyBuf.byteLength > 0) {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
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

describe("createMoleculerWebPaymosRoute over real Node HTTP streams & Moleculer broker", () => {
  it("disables moleculer-web JSON/urlencoded body parsers and verifies unmodified raw bytes + emits Moleculer events", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    const emitted: PaymosWebhookEvent[] = [];
    broker.createService({
      name: "listener",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          emitted.push(ctx.params);
        },
      },
    });
    await broker.start();

    const capturedRaw: string[] = [];
    const route = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      webhookSecret: "whsec_route_secret",
      nowSeconds: 1700000000,
      onEvent: async (_event, ctx) => {
        capturedRaw.push(ctx.rawBody);
      },
    });

    expect(route.path).toBe("/webhooks/paymos");
    expect(route.bodyParsers).toEqual({ json: false, urlencoded: false });
    expect(route.autoAliases).toBe(false);
    expect(route.mappingPolicy).toBe("restrict");

    const port = await startRouteServer(route, broker);

    // Non-canonical whitespace & UTF-8 emoji: re-serializing JSON would break HMAC!
    const rawBody =
      '{  "event_id" : "evt_raw_ws" , "event_type":"invoice.paid", "version": 1, "occurred_at": 1700000000, "data": { "invoice_id": "inv_ws", "note": "café ✓" } }';
    const sig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_route_secret",
      secondarySecret: "whsec_next_secret",
      timestamp: 1700000000,
      rawBody,
    });

    const resp = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-webhook-signature": sig,
      },
      body: rawBody,
    });

    expect(resp.status).toBe(200);
    expect(resp.headers["x-content-type-options"]).toBe("nosniff");
    expect(resp.headers["cache-control"]).toBe("no-store");
    expect(resp.json).toEqual({ received: true, duplicate: false });
    expect(capturedRaw).toEqual([rawBody]);
    expect(emitted).toHaveLength(1);
    expect(emitted[0]!.event_id).toBe("evt_raw_ws");

    // Duplicate delivery returns 200 duplicate: true without re-invoking onEvent or re-emitting
    const dupResp = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": sig,
      },
      body: rawBody,
    });
    expect(dupResp.status).toBe(200);
    expect(dupResp.json).toEqual({ received: true, duplicate: true });
    expect(emitted).toHaveLength(1);
  });

  it("returns RFC 9457 405, 415, 413 (Content-Length & chunked stream), 401 (oracle-free, duplicate header, skew), and 400", async () => {
    const route = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_strict",
      maxBodyBytes: 128,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
      onEvent: async () => undefined,
    });
    const port = await startRouteServer(route);

    // 405 Method Not Allowed with Allow: POST
    const r405 = await sendRawHttp(port, { method: "GET" });
    expect(r405.status).toBe(405);
    expect(r405.headers.allow).toBe("POST");
    expect(r405.headers["content-type"]).toBe("application/problem+json; charset=utf-8");
    expect(r405.headers["x-content-type-options"]).toBe("nosniff");
    expect(r405.headers["cache-control"]).toBe("no-store");
    expect(r405.json).toMatchObject({
      type: "https://paymos.io/docs/errors/codes#method_not_allowed",
      status: 405,
      code: "method_not_allowed",
    });

    // 415 Unsupported Media Type
    const r415 = await sendRawHttp(port, {
      headers: { "content-type": "text/plain" },
      body: "hello",
    });
    expect(r415.status).toBe(415);
    expect(r415.json).toMatchObject({
      type: "https://paymos.io/docs/errors/codes#unsupported_media_type",
      status: 415,
      code: "unsupported_media_type",
    });

    // 413 Payload Too Large via declared Content-Length
    const bigBody = "a".repeat(256);
    const r413Len = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1700000000,v1=${"a".repeat(64)}`,
      },
      body: bigBody,
    });
    expect(r413Len.status).toBe(413);
    expect(r413Len.json.code).toBe("payload_too_large");

    // 413 Payload Too Large via chunked stream (no Content-Length)
    const r413Chunked = await sendRawHttp(port, {
      chunked: true,
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1700000000,v1=${"a".repeat(64)}`,
      },
      body: bigBody,
    });
    expect(r413Chunked.status).toBe(413);
    expect(r413Chunked.json.code).toBe("payload_too_large");

    // 401 duplicate X-Webhook-Signature raw headers (split t= and v1= bypass attempt)
    const tinyBody = '{"event_id":"e","event_type":"invoice.paid","version":1,"occurred_at":1,"data":{}}';
    const validSigHeader = buildPaymosWebhookSignatureHeader({
      secret: "whsec_strict",
      timestamp: 1700000000,
      rawBody: tinyBody,
    });
    const [tPart, v1Part] = validSigHeader.split(",");
    const rDupHeader = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": [tPart!, v1Part!],
      },
      body: tinyBody,
    });
    expect(rDupHeader.status).toBe(401);
    expect(rDupHeader.json.code).toBe("invalid_signature");

    // 401 timestamp_skew
    const oldSig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_strict",
      timestamp: 1699990000,
      rawBody: tinyBody,
    });
    const rSkew = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": oldSig },
      body: tinyBody,
    });
    expect(rSkew.status).toBe(401);
    expect(rSkew.json.code).toBe("timestamp_skew");

    // 400 invalid UTF-8 bytes (signed!)
    const badUtf8 = Buffer.from([0xff, 0xfe, 0x80]);
    const sigUtf8 = buildPaymosWebhookSignatureHeader({
      secret: "whsec_strict",
      timestamp: 1700000000,
      rawBody: badUtf8,
    });
    const rUtf8 = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigUtf8 },
      body: badUtf8,
    });
    expect(rUtf8.status).toBe(400);
    expect(rUtf8.json.code).toBe("invalid_utf8");

    // 400 invalid JSON (signed!)
    const badJson = "{not-json";
    const sigJson = buildPaymosWebhookSignatureHeader({
      secret: "whsec_strict",
      timestamp: 1700000000,
      rawBody: badJson,
    });
    const rJson = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigJson },
      body: badJson,
    });
    expect(rJson.status).toBe(400);
    expect(rJson.json.code).toBe("invalid_json");

    // Zero secret-presence oracle when webhookSecret is unconfigured
    const unconfRoute = createMoleculerWebPaymosRoute({
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
      onEvent: async () => undefined,
    });
    const unconfPort = await startRouteServer(unconfRoute);
    const noSig = await sendRawHttp(unconfPort, {
      headers: { "content-type": "application/json" },
      body: tinyBody,
    });
    const freshForged = await sendRawHttp(unconfPort, {
      headers: { "content-type": "application/json", "x-webhook-signature": validSigHeader },
      body: tinyBody,
    });
    const expiredUnconf = await sendRawHttp(unconfPort, {
      headers: { "content-type": "application/json", "x-webhook-signature": oldSig },
      body: tinyBody,
    });
    expect(noSig.status).toBe(401);
    expect(freshForged.status).toBe(401);
    expect(noSig.json).toEqual(freshForged.json);
    expect(expiredUnconf.status).toBe(401);
    expect(expiredUnconf.json).toEqual(rSkew.json);
  });

  it("returns 503 Retry-After: 5 on in_flight / overloaded dedup and static RFC 9457 500 with ZERO err.message leak", async () => {
    let releaseFirst: (() => void) | null = null;
    let shouldThrow = false;

    const dedupStore = new InMemoryWebhookDedupStore({ maxEntries: 1 });
    const route = createMoleculerWebPaymosRoute({
      webhookSecret: "whsec_dedup",
      nowSeconds: 1700000000,
      dedupStore,
      onEvent: async (event) => {
        if (shouldThrow) {
          throw new Error("Sensitive Postgres failure sk_live_NeverLeak999");
        }
        if (event.event_id === "evt_lock") {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
        }
      },
    });
    const port = await startRouteServer(route);

    const bodyLock = JSON.stringify({
      event_id: "evt_lock",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_lock" },
    });
    const sigLock = buildPaymosWebhookSignatureHeader({
      secret: "whsec_dedup",
      timestamp: 1700000000,
      rawBody: bodyLock,
    });

    const firstReq = sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigLock },
      body: bodyLock,
    });
    await new Promise((r) => setTimeout(r, 20));

    // Concurrent same event_id -> 503 Retry-After: 5 event_in_flight
    const rInFlight = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigLock },
      body: bodyLock,
    });
    expect(rInFlight.status).toBe(503);
    expect(rInFlight.headers["retry-after"]).toBe("5");
    expect(rInFlight.json.code).toBe("event_in_flight");

    // Different event_id while maxEntries=1 is saturated in-flight -> 503 Retry-After: 5 webhook_overloaded
    const bodyOther = JSON.stringify({
      event_id: "evt_other",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_other" },
    });
    const sigOther = buildPaymosWebhookSignatureHeader({
      secret: "whsec_dedup",
      timestamp: 1700000000,
      rawBody: bodyOther,
    });
    const rOverloaded = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigOther },
      body: bodyOther,
    });
    expect(rOverloaded.status).toBe(503);
    expect(rOverloaded.headers["retry-after"]).toBe("5");
    expect(rOverloaded.json.code).toBe("webhook_overloaded");

    releaseFirst!();
    expect((await firstReq).status).toBe(200);

    // Handler throws -> 500 static RFC 9457, ZERO err.message leak, lock released so retry succeeds
    shouldThrow = true;
    const rFail = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigOther },
      body: bodyOther,
    });
    expect(rFail.status).toBe(500);
    expect(rFail.json).toEqual({
      type: "https://paymos.io/docs/errors/codes#webhook_handler_error",
      title: "Internal Server Error",
      status: 500,
      detail: "Webhook handler failed.",
      code: "webhook_handler_error",
    });
    expect(rFail.body).not.toContain("Postgres");
    expect(rFail.body).not.toContain("NeverLeak999");

    shouldThrow = false;
    const rRetry = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sigOther },
      body: bodyOther,
    });
    expect(rRetry.status).toBe(200);
    expect(rRetry.json).toEqual({ received: true, duplicate: false });
  });

  it("delegates exact raw bytes to paymos.processWebhook via serviceAction mode and maps Moleculer errors to RFC 9457", async () => {
    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    const events: PaymosWebhookEvent[] = [];

    broker.createService({
      name: "paymos",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_delegate",
          webhookNowSeconds: () => 1700000000,
        }),
      ],
    });
    broker.createService({
      name: "consumer",
      events: {
        "paymos.webhook.withdrawal.completed"(ctx: Context<PaymosWebhookEvent>) {
          events.push(ctx.params);
        },
      },
    });
    await broker.start();

    const route = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      serviceAction: "paymos.processWebhook",
      broker,
    });
    const port = await startRouteServer(route, broker);

    const body = JSON.stringify({
      event_id: "evt_delegated_1",
      event_type: "withdrawal.completed",
      version: 1,
      occurred_at: 1700000000,
      data: { withdrawal_id: "wdr_99", status: "completed" },
    });
    const sig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_delegate",
      timestamp: 1700000000,
      rawBody: body,
    });

    const okResp = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sig },
      body,
    });
    expect(okResp.status).toBe(200);
    expect(okResp.json).toEqual({ received: true, duplicate: false });
    expect(events).toHaveLength(1);
    expect(events[0]!.event_id).toBe("evt_delegated_1");

    // Duplicate delivery via serviceAction returns 200 duplicate: true
    const dupResp = await sendRawHttp(port, {
      headers: { "content-type": "application/json", "x-webhook-signature": sig },
      body,
    });
    expect(dupResp.status).toBe(200);
    expect(dupResp.json).toEqual({ received: true, duplicate: true });

    // Bad signature via serviceAction maps to RFC 9457 401
    const badResp = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": `t=1700000000,v1=${"0".repeat(64)}`,
      },
      body,
    });
    expect(badResp.status).toBe(401);
    expect(badResp.headers["content-type"]).toBe("application/problem+json; charset=utf-8");
    expect(badResp.json.code).toBe("invalid_signature");
  });

  it("enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test BEFORE dedup and onEvent in direct route mode (R10-A5-02)", async () => {
    expect(() =>
      createMoleculerWebPaymosRoute({
        apiKey: "pk_live_route_1",
        webhookSecret: "whsec_test_route_mismatch",
      }),
    ).toThrow(/conflicts with the configured Paymos API key or environment/);

    const dedupStore = new InMemoryWebhookDedupStore({ maxEntries: 50 });
    const received: PaymosWebhookEvent[] = [];
    const liveSecret = "whsec_live_route_parity";
    const route = createMoleculerWebPaymosRoute({
      apiKey: "pk_live_route_parity",
      webhookSecret: () => liveSecret,
      nowSeconds: 1700000000,
      dedupStore,
      onEvent: (event) => {
        received.push(event);
      },
    });
    const port = await startRouteServer(route);

    for (const [idx, badData] of [
      { invoice_id: "inv_1", is_test: true },
      { invoice_id: "inv_1" },
      { invoice_id: "inv_1", is_test: "false" },
      { invoice_id: "inv_1", is_test: 0 },
      { invoice_id: "inv_1", is_test: null },
    ].entries()) {
      const badBody = JSON.stringify({
        event_id: `evt_route_bad_${idx}`,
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
      const resp = await sendRawHttp(port, {
        headers: { "content-type": "application/json", "x-webhook-signature": sig },
        body: badBody,
      });
      expect(resp.status).toBe(403);
      expect(resp.json).toEqual({
        type: "https://paymos.io/docs/errors/codes#environment_mismatch",
        title: "Forbidden",
        status: 403,
        detail:
          "Webhook secret or event environment does not match the configured Paymos environment.",
        code: "environment_mismatch",
      });
    }
    expect(dedupStore.size).toBe(0);
    expect(received).toHaveLength(0);

    // Dynamic resolver returning mismatched whsec_test_* secret against pk_live_* fails closed with HTTP 403
    const dynMismatchRoute = createMoleculerWebPaymosRoute({
      apiKey: "pk_live_dyn",
      webhookSecret: () => "whsec_test_dyn_mismatch",
      nowSeconds: 1700000000,
      onEvent: () => {
        received.push({} as PaymosWebhookEvent);
      },
    });
    const dynPort = await startRouteServer(dynMismatchRoute);
    const liveBody = JSON.stringify({
      event_id: "evt_route_live_ok",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_ok", is_test: false },
    });
    const dynResp = await sendRawHttp(dynPort, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": buildPaymosWebhookSignatureHeader({
          secret: "whsec_test_dyn_mismatch",
          timestamp: 1700000000,
          rawBody: liveBody,
        }),
      },
      body: liveBody,
    });
    expect(dynResp.status).toBe(403);
    expect(dynResp.json.code).toBe("environment_mismatch");
    expect(received).toHaveLength(0);

    // Valid live event passes and populates dedup
    const okResp = await sendRawHttp(port, {
      headers: {
        "content-type": "application/json",
        "x-webhook-signature": buildPaymosWebhookSignatureHeader({
          secret: liveSecret,
          timestamp: 1700000000,
          rawBody: liveBody,
        }),
      },
      body: liveBody,
    });
    expect(okResp.status).toBe(200);
    expect(dedupStore.completedCount).toBe(1);
    expect(received).toHaveLength(1);
  });

  it("security [Class 1]: webhook-only serviceAction works without authorize while Merchant API credentials require authorize and non-webhook actions fail closed 403", async () => {
    // Merchant API credentials without authorize fail closed eagerly
    expect(() =>
      PaymosServiceMixin({
        apiKey: "pk_test_route_noauth",
        apiSecret: "sk_test_route_noauth",
        webhookSecret: "whsec_route_noauth",
      }),
    ).toThrow(PaymosConfigurationError);

    const broker = new ServiceBroker({ logger: false });
    brokers.push(broker);
    const events: PaymosWebhookEvent[] = [];
    let upstreamCalls = 0;

    // 1. Webhook-only service without authorize: processWebhook verifies HMAC-SHA256,
    //    but Merchant API actions fail closed 403 PAYMOS_FORBIDDEN
    broker.createService({
      name: "paymosWhOnly",
      mixins: [
        PaymosServiceMixin({
          webhookSecret: "whsec_webroute_only",
          webhookNowSeconds: () => 1700000000,
          fetch: async () => {
            upstreamCalls += 1;
            return new Response(JSON.stringify({ server_time: 1700000000 }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        }),
      ],
    });

    // 2. Merchant API + webhook service with authorize allowing only processWebhook
    broker.createService({
      name: "paymosMerchantAuth",
      mixins: [
        PaymosServiceMixin({
          apiKey: "pk_test_webroute_auth",
          apiSecret: "sk_test_webroute_auth",
          webhookSecret: "whsec_test_webroute_auth",
          webhookNowSeconds: () => 1700000000,
          authorize: (_ctx, op) => op === "processWebhook",
          fetch: async () => {
            upstreamCalls += 1;
            return new Response(JSON.stringify({ invoice_id: "inv_never" }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        }),
      ],
    });

    broker.createService({
      name: "whObserver",
      events: {
        "paymos.webhook.invoice.paid"(ctx: Context<PaymosWebhookEvent>) {
          events.push(ctx.params);
        },
      },
    });
    await broker.start();

    // Verify webhook-only route succeeds on valid HMAC signature
    const whOnlyRoute = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      serviceAction: "paymosWhOnly.processWebhook",
      broker,
    });
    const whOnlyPort = await startRouteServer(whOnlyRoute, broker);

    const body1 = JSON.stringify({
      event_id: "evt_wr_c1_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_wr_1", is_test: true },
    });
    const sig1 = buildPaymosWebhookSignatureHeader({
      secret: "whsec_webroute_only",
      timestamp: 1700000000,
      rawBody: body1,
    });
    const ok1 = await sendRawHttp(whOnlyPort, {
      headers: { "content-type": "application/json", "x-webhook-signature": sig1 },
      body: body1,
    });
    expect(ok1.status).toBe(200);
    expect(ok1.json).toEqual({ received: true, duplicate: false });

    // Webhook-only service rejects non-webhook actions fail-closed with 403 PAYMOS_FORBIDDEN
    const whOnlyErr = (await broker
      .call("paymosWhOnly.getServerTime")
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(whOnlyErr).toBeInstanceOf(PaymosMoleculerError);
    expect(whOnlyErr.code).toBe(403);
    expect(whOnlyErr.type).toBe("PAYMOS_FORBIDDEN");

    // Verify Merchant API + webhook service allows processWebhook via authorize, rejects getInvoice 403
    const merchantRoute = createMoleculerWebPaymosRoute({
      path: "/webhooks/paymos",
      serviceAction: "paymosMerchantAuth.processWebhook",
      broker,
    });
    const merchantPort = await startRouteServer(merchantRoute, broker);
    const body2 = JSON.stringify({
      event_id: "evt_wr_c1_2",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_wr_2", is_test: true },
    });
    const sig2 = buildPaymosWebhookSignatureHeader({
      secret: "whsec_test_webroute_auth",
      timestamp: 1700000000,
      rawBody: body2,
    });
    const ok2 = await sendRawHttp(merchantPort, {
      headers: { "content-type": "application/json", "x-webhook-signature": sig2 },
      body: body2,
    });
    expect(ok2.status).toBe(200);
    expect(events).toHaveLength(2);

    const merchantDenied = (await broker
      .call("paymosMerchantAuth.getInvoice", { invoice_id: "inv_1" })
      .catch((e: unknown) => e)) as PaymosMoleculerError;
    expect(merchantDenied).toBeInstanceOf(PaymosMoleculerError);
    expect(merchantDenied.code).toBe(403);
    expect(merchantDenied.type).toBe("PAYMOS_FORBIDDEN");
    expect(upstreamCalls).toBe(0);
  });
});
