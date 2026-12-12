import { describe, expect, it } from "vitest";
import {
  PAYMOS_API_BASE_URL,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PAYMOS_WITHDRAWAL_NETWORKS,
  buildCanonicalQuery,
  isPaymosWebhookEventType,
  sha256BodyHash,
  signRequestHeaders,
} from "../src/index.js";
import {
  constructPaymosWebhookEvent,
  verifyPaymosWebhook,
} from "../src/webhooks.js";

describe("Paymos SDK conformance vectors & canonical product constants", () => {
  it("pins the canonical post_signing vector from sdk-conformance/contract.json", () => {
    const body = '{"amount":"10.00"}';
    expect(sha256BodyHash(body)).toBe(
      "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    );

    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body,
    });

    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    );
    expect(signed.headers[PAYMOS_TIMESTAMP_HEADER]).toBe("1700000000");
    expect(signed.headers.Authorization).toBe(signed.authorization);
  });

  it("pins the canonical post_empty_body_signing vector (bodyHash is empty string, never sha256(''))", () => {
    expect(sha256BodyHash("")).toBe("");
    expect(sha256BodyHash(new Uint8Array(0))).toBe("");

    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );
  });

  it("pins the canonical get_query_signing vector with sorted RFC 3986 keys and values", () => {
    const query = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(query).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const signed = signRequestHeaders({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query,
      body: "",
    });

    expect(signed.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("pins the canonical webhook dual-v1 rotation vector from sdk-conformance/contract.json", () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const header =
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

    const verified = verifyPaymosWebhook({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.matchedIndex).toBe(1);
      expect(verified.signatureCount).toBe(2);
      expect(verified.matchedSignature).toBe(
        "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
      );
    }

    const event = constructPaymosWebhookEvent({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(event.event_id).toBe("evt_123");
    expect(event.event_type).toBe("invoice.paid");
    expect(event.data).toEqual({ invoice_id: "inv_123" });
  });

  it("verifies TON raw and friendly schema v1/v2 webhook vectors", () => {
    const rawInvoice = constructPaymosWebhookEvent<{
      invoice_id: string;
      payment: { address: string; network: string };
    }>({
      secret: "whsec_sdk_fixture",
      signatureHeader:
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
      rawBody:
        '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      nowSeconds: 1700000000,
    });
    expect(rawInvoice.data.payment.network).toBe("TON");
    expect(rawInvoice.data.payment.address).toBe(
      "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",
    );

    const friendlyV2 = constructPaymosWebhookEvent<{
      destination_address: string;
      type: string;
    }>({
      secret: "whsec_sdk_fixture",
      signatureHeader:
        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
      rawBody:
        '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      nowSeconds: 1700000000,
    });
    expect(friendlyV2.version).toBe(2);
    expect(friendlyV2.data.type).toBe("refund");
    expect(friendlyV2.data.destination_address).toBe(
      "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
    );
  });

  it("enforces canonical Paymos product truths: 4 stablecoins + 1 gold-backed XAUT, 13 deposit / 11 withdrawal networks, 45 fiat currencies, 18 webhook events", () => {
    expect(PAYMOS_API_BASE_URL).toBe("https://api.paymos.io");
    expect(PAYMOS_TIMESTAMP_HEADER).toBe("X-Request-Timestamp");
    expect(PAYMOS_WEBHOOK_SIGNATURE_HEADER).toBe("X-Webhook-Signature");

    // 4 stablecoins + 1 gold-backed token (XAUT is never classified as a stablecoin)
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_STABLECOINS).not.toContain("XAUT");
    expect(PAYMOS_CRYPTO_ASSETS).toHaveLength(5);

    // 13 mainnet deposit networks; 11 withdrawal networks (NEAR and SUI deposit-only; Tron is TRC20)
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_DEPOSIT_NETWORKS).toContain("TRC20");
    expect(PAYMOS_DEPOSIT_NETWORKS).not.toContain("tron");
    expect(PAYMOS_DEPOSIT_NETWORKS).not.toContain("TRON");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("NEAR");
    expect(PAYMOS_WITHDRAWAL_NETWORKS).not.toContain("SUI");

    // 45 ISO-4217 fiat currencies + 5 crypto = 50 total
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(new Set(PAYMOS_FIAT_CURRENCIES).size).toBe(45);
    expect(PAYMOS_CURRENCIES).toHaveLength(50);

    // 18 canonical webhook event types + prototype-safe lookup
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
    expect(isPaymosWebhookEventType("invoice.paid")).toBe(true);
    expect(isPaymosWebhookEventType("toString")).toBe(false);
    expect(isPaymosWebhookEventType("constructor")).toBe(false);
    expect(isPaymosWebhookEventType("__proto__")).toBe(false);
  });
});
