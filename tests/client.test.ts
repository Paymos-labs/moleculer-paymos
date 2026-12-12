import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  PaymosHttpClient,
  isValidBaseUrl,
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("PaymosHttpClient signing, SSRF hardening, retries & resource validation", () => {
  it("signs requests with canonical HMAC-SHA256 headers and omits network for fiat invoices", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      clock: () => 1_700_000_000_000,
      fetch: async (input, init) => {
        calls.push({ url: String(input), init: init ?? {} });
        return jsonResponse({
          invoice_id: "inv_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_1",
          order: { external_id: "ord-1", amount: "47.00", currency: "USD" },
          created_at: 1700000000,
          updated_at: 1700000000,
        });
      },
    });

    const invoice = await client.createInvoice(
      {
        project_id: "prj_1",
        amount: "47.00",
        currency: "USD",
        network: "TRC20", // MUST be stripped for fiat-priced invoices
        external_order_id: "ord-1",
      },
      { idempotencyKey: "idem-ord-1" },
    );

    expect(invoice.invoice_id).toBe("inv_1");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe("https://api.paymos.io/v1/invoices");
    const headers = calls[0]!.init.headers as Headers;
    expect(headers.get("authorization")).toMatch(/^HMAC-SHA256 pk_test_demo:[A-Za-z0-9+/=]+$/);
    expect(headers.get("x-request-timestamp")).toBe("1700000000");
    expect(headers.get("idempotency-key")).toBe("idem-ord-1");
    const sentBody = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(sentBody.network).toBeUndefined();
    expect(calls[0]!.init.redirect).toBe("manual");
  });

  it("preserves network for crypto-priced invoices (including XAUT) and rejects 'tron'", async () => {
    let capturedBody: Record<string, unknown> = {};
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      fetch: async (_input, init) => {
        capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return jsonResponse({ invoice_id: "inv_xaut" });
      },
    });

    await client.createInvoice({
      project_id: "prj_1",
      amount: "0.25",
      currency: "xaut",
      network: "erc20",
      external_order_id: "ord-xaut",
    });
    expect(capturedBody.currency).toBe("XAUT");
    expect(capturedBody.network).toBe("ERC20");

    expect(() =>
      client.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USDT",
        network: "tron",
        external_order_id: "ord-bad-net",
      }),
    ).toThrow(/TRC20/);
  });

  it("enforces strict HTTPS-only anti-SSRF baseUrl rules and prohibits http:// for live keys", () => {
    expect(isValidBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidBaseUrl("http://api.paymos.io")).toBe(false);
    expect(isValidBaseUrl("https://169.254.169.254")).toBe(false);
    expect(isValidBaseUrl("https://10.0.0.1")).toBe(false);
    expect(isValidBaseUrl("https://192.168.1.5")).toBe(false);
    expect(isValidBaseUrl("https://[::1]")).toBe(true);
    expect(isValidBaseUrl("http://127.0.0.1:8080")).toBe(false);
    expect(isValidBaseUrl("http://127.0.0.1:8080", { allowInsecureLocalhost: true })).toBe(true);
    expect(isValidBaseUrl("https://service.internal")).toBe(false);
    expect(isValidBaseUrl("https://user:pass@api.paymos.io")).toBe(false);
    expect(isValidBaseUrl("https://api.paymos.io/v1")).toBe(false);

    // Test key without allowInsecureLocalhost or custom fetch rejects http://127.0.0.1
    expect(
      () =>
        new PaymosHttpClient({
          apiKey: "pk_test_demo",
          apiSecret: "sk_test_demo",
          baseUrl: "http://127.0.0.1:9999",
        }),
    ).toThrow(PaymosConfigurationError);

    // Live key ALWAYS rejects cleartext http:// even with allowInsecureLocalhost & custom fetch
    expect(
      () =>
        new PaymosHttpClient({
          apiKey: "pk_live_demo",
          apiSecret: "sk_live_demo",
          baseUrl: "http://127.0.0.1:9999",
          allowInsecureLocalhost: true,
          fetch: async () => jsonResponse({}),
        }),
    ).toThrow(PaymosConfigurationError);
  });

  it("refuses 3xx redirects and response.redirected === true fail-closed", async () => {
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      retry: false,
      fetch: async () =>
        new Response(null, { status: 302, headers: { location: "https://evil.example/steal" } }),
    });

    await expect(client.getInvoice("inv_1")).rejects.toThrow(/redirect/i);
  });

  it("enforces streaming maxResponseBytes cap on chunked responses", async () => {
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      maxResponseBytes: 32,
      retry: false,
      fetch: async () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode("x".repeat(20)));
              controller.enqueue(new TextEncoder().encode("y".repeat(20)));
              controller.close();
            },
          }),
          { status: 200 },
        ),
    });

    await expect(client.getInvoice("inv_1")).rejects.toThrow(/maxResponseBytes/);
  });

  it("enforces per-attempt timeoutMs via AbortSignal", async () => {
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      timeoutMs: 30,
      retry: false,
      fetch: async (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(init.signal?.reason ?? new Error("aborted"));
          });
        }),
    });

    await expect(client.getInvoice("inv_slow")).rejects.toThrow(PaymosError);
  });

  it("retries GET on 503 and POST on 429 honoring Retry-After, but NEVER retries POST on 503", async () => {
    const slept: number[] = [];
    let getAttempts = 0;
    const client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      retry: { maxRetries: 2, baseDelayMs: 50, maxRetryDelayMs: 5000 },
      sleep: async (ms) => {
        slept.push(ms);
      },
      fetch: async (_input, init) => {
        if (init?.method === "GET") {
          getAttempts += 1;
          if (getAttempts === 1) {
            return jsonResponse({ title: "Unavailable" }, 503, { "retry-after": "1" });
          }
          return jsonResponse({ invoice_id: "inv_retried" });
        }
        return jsonResponse({ title: "Unavailable" }, 503);
      },
    });

    const inv = await client.getInvoice("inv_retried");
    expect(inv.invoice_id).toBe("inv_retried");
    expect(getAttempts).toBe(2);
    expect(slept).toEqual([1000]);

    // POST on 503 must NOT retry
    let postAttempts = 0;
    const postClient = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      retry: { maxRetries: 2, baseDelayMs: 10 },
      sleep: async () => undefined,
      fetch: async () => {
        postAttempts += 1;
        return jsonResponse({ title: "Unavailable" }, 503);
      },
    });
    await expect(
      postClient.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord-no-retry",
      }),
    ).rejects.toBeInstanceOf(PaymosApiError);
    expect(postAttempts).toBe(1);

    // POST on 429 DOES retry cleanly
    let post429Attempts = 0;
    const post429Client = new PaymosHttpClient({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      retry: { maxRetries: 1, baseDelayMs: 10 },
      sleep: async () => undefined,
      fetch: async () => {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return jsonResponse({ title: "Too Many Requests" }, 429, { "retry-after": "0" });
        }
        return jsonResponse({ invoice_id: "inv_after_429" });
      },
    });
    const after429 = await post429Client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USD",
      external_order_id: "ord-429",
    });
    expect(after429.invoice_id).toBe("inv_after_429");
    expect(post429Attempts).toBe(2);
  });

  it("enforces Payment vs Payout key separation, deposit-only withdrawal rejections, and refund field bans", async () => {
    // Rejects swapped secret prefixes (rs_*, whsec_*, env mismatch)
    expect(
      () =>
        new PaymosHttpClient({
          apiKey: "pk_test_1",
          apiSecret: "rs_test_wrong",
        }),
    ).toThrow(PaymosConfigurationError);
    expect(
      () =>
        new PaymosHttpClient({
          apiKey: "pk_test_1",
          apiSecret: "sk_live_mismatch",
        }),
    ).toThrow(PaymosConfigurationError);

    const client = new PaymosHttpClient({
      apiKey: "pk_test_pay",
      apiSecret: "sk_test_pay",
      payoutApiKey: "rk_test_out",
      payoutApiSecret: "sk_test_out",
      fetch: async () => jsonResponse({}),
    });

    // Rejects NEAR / SUI deposit-only networks and "tron" on withdrawals
    expect(() =>
      client.createWithdrawal({
        destination_address: "near.account",
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "w-1",
      }),
    ).toThrow(/deposit-only/i);
    expect(() =>
      client.createWithdrawal({
        destination_address: "0xsui",
        network: "SUI",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "w-2",
      }),
    ).toThrow(/deposit-only/i);
    expect(() =>
      client.createWithdrawal({
        destination_address: "TAddr123",
        network: "tron",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "w-3",
      }),
    ).toThrow(/TRC20/);

    // Rejects client-supplied amount/address on server-calculated refunds
    expect(() =>
      client.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref-1",
        amount: "5.00",
      } as unknown as Parameters<typeof client.createRefund>[0]),
    ).toThrow(/server-calculated/i);

    // Zero secret exposure in JSON.stringify / util.inspect
    const dumped = JSON.stringify(client) + inspect(client);
    expect(dumped).not.toContain("pk_test_pay");
    expect(dumped).not.toContain("sk_test_pay");
    expect(dumped).not.toContain("rk_test_out");
    expect(dumped).not.toContain("sk_test_out");
  });
});
