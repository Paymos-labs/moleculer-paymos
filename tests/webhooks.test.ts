import { describe, expect, it } from "vitest";
import {
  InMemoryWebhookDedupStore,
  PaymosWebhookPayloadError,
  PaymosWebhookSignatureError,
  assertPaymosWebhookSignature,
  buildPaymosWebhookSignatureHeader,
  buildWebhookProblemDetails,
  constructPaymosWebhookEvent,
  hasDuplicateRawHeader,
  parsePaymosWebhookPayload,
  parsePaymosWebhookSignatureHeader,
  verifyPaymosWebhook,
} from "../src/webhooks.js";

const SAMPLE_BODY = JSON.stringify({
  event_id: "evt_001",
  event_type: "invoice.paid",
  version: 1,
  occurred_at: 1700000000,
  data: { invoice_id: "inv_001", status: "paid" },
});

describe("@paymos/moleculer/webhooks standalone verification & O(1) dedup store", () => {
  it("supports dual-v1 secret rotation and constant-time verification", () => {
    const header = buildPaymosWebhookSignatureHeader({
      secret: "whsec_old_secret",
      secondarySecret: "whsec_new_secret",
      timestamp: 1700000000,
      rawBody: SAMPLE_BODY,
    });

    const matchOld = verifyPaymosWebhook({
      secret: "whsec_old_secret",
      signatureHeader: header,
      rawBody: SAMPLE_BODY,
      nowSeconds: 1700000100,
    });
    expect(matchOld.valid).toBe(true);
    if (matchOld.valid) expect(matchOld.matchedIndex).toBe(0);

    const matchNew = verifyPaymosWebhook({
      secret: "whsec_new_secret",
      signatureHeader: header,
      rawBody: SAMPLE_BODY,
      nowSeconds: 1700000100,
    });
    expect(matchNew.valid).toBe(true);
    if (matchNew.valid) expect(matchNew.matchedIndex).toBe(1);

    const mismatch = verifyPaymosWebhook({
      secret: "whsec_wrong_secret",
      signatureHeader: header,
      rawBody: SAMPLE_BODY,
      nowSeconds: 1700000100,
    });
    expect(mismatch.valid).toBe(false);
    if (!mismatch.valid) expect(mismatch.reason).toBe("signature_mismatch");
  });

  it("enforces bounded replay tolerance and rejects expired or future timestamps", () => {
    const header = buildPaymosWebhookSignatureHeader({
      secret: "whsec_replay",
      timestamp: 1700000000,
      rawBody: SAMPLE_BODY,
    });

    // Exactly at tolerance boundary (300s) -> valid
    expect(
      verifyPaymosWebhook({
        secret: "whsec_replay",
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        nowSeconds: 1700000300,
        toleranceSeconds: 300,
      }).valid,
    ).toBe(true);

    // 301s skew -> rejected with timestamp_skew
    expect(() =>
      assertPaymosWebhookSignature({
        secret: "whsec_replay",
        signatureHeader: header,
        rawBody: SAMPLE_BODY,
        nowSeconds: 1700000301,
        toleranceSeconds: 300,
      }),
    ).toThrow(PaymosWebhookSignatureError);

    const pastSkew = verifyPaymosWebhook({
      secret: "whsec_replay",
      signatureHeader: header,
      rawBody: SAMPLE_BODY,
      nowSeconds: 1699999699,
      toleranceSeconds: 300,
    });
    expect(pastSkew.valid).toBe(false);
    if (!pastSkew.valid) expect(pastSkew.reason).toBe("timestamp_skew");
  });

  it("rejects malformed X-Webhook-Signature headers and detects duplicate raw headers", () => {
    const validHex = "a".repeat(64);
    expect(parsePaymosWebhookSignatureHeader("")).toBeNull();
    expect(parsePaymosWebhookSignatureHeader(`t =1700000000,v1=${validHex}`)).toBeNull();
    expect(parsePaymosWebhookSignatureHeader(`t=01700000000,v1=${validHex}`)).toBeNull();
    expect(parsePaymosWebhookSignatureHeader(`t=1700000000,t=1700000000,v1=${validHex}`)).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000,v1=short")).toBeNull();
    expect(parsePaymosWebhookSignatureHeader(`t=1700000000,v1=${validHex}\r\n`)).toBeNull();
    expect(
      parsePaymosWebhookSignatureHeader(
        `t=1700000000,${Array.from({ length: 17 }, () => `v1=${validHex}`).join(",")}`,
      ),
    ).toBeNull();

    expect(
      hasDuplicateRawHeader(
        ["X-Webhook-Signature", "t=1700000000", "x-webhook-signature", `v1=${validHex}`],
        "x-webhook-signature",
      ),
    ).toBe(true);
    expect(
      hasDuplicateRawHeader(
        ["X-Webhook-Signature", `t=1700000000,v1=${validHex}`, "Content-Type", "application/json"],
        "x-webhook-signature",
      ),
    ).toBe(false);
  });

  it("rejects invalid UTF-8, unpaired surrogates, prototype-pollution event_types, and strips __proto__ inside data", () => {
    // Invalid UTF-8 byte sequence
    expect(() => parsePaymosWebhookPayload(new Uint8Array([0xff, 0xfe, 0xfd]))).toThrow(
      PaymosWebhookPayloadError,
    );

    // Unpaired UTF-16 surrogate in JS string
    expect(() => parsePaymosWebhookPayload('{"event_id":"\ud800"}')).toThrow(
      PaymosWebhookPayloadError,
    );

    // Unknown event type & Object.prototype property names rejected
    for (const badType of ["__proto__", "constructor", "toString", "custom.unknown"]) {
      const badJson = JSON.stringify({
        event_id: "evt_bad",
        event_type: badType,
        version: 1,
        occurred_at: 1700000000,
        data: {},
      });
      expect(() => parsePaymosWebhookPayload(badJson)).toThrow(PaymosWebhookPayloadError);
    }

    // Valid event with __proto__ / constructor embedded in data -> stripped cleanly!
    const pollutedBody =
      '{"event_id":"evt_clean","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","__proto__":{"pwned":true},"constructor":{"prototype":{"evil":1}}}}';
    const sig = buildPaymosWebhookSignatureHeader({
      secret: "whsec_proto",
      timestamp: 1700000000,
      rawBody: pollutedBody,
    });
    const ev = constructPaymosWebhookEvent({
      secret: "whsec_proto",
      signatureHeader: sig,
      rawBody: pollutedBody,
      nowSeconds: 1700000000,
    });
    expect(ev.data.invoice_id).toBe("inv_1");
    expect(Object.prototype.hasOwnProperty.call(ev.data, "__proto__")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(ev.data, "constructor")).toBe(false);
    expect(({} as Record<string, unknown>).pwned).toBeUndefined();
    expect(({} as Record<string, unknown>).evil).toBeUndefined();
  });

  it("enforces InMemoryWebhookDedupStore state machine, monotonic TTL, O(1) eviction, and overloaded cap", () => {
    let nowMs = 1_000;
    const store = new InMemoryWebhookDedupStore({
      maxEntries: 3,
      ttlMs: 10_000,
      inFlightTtlMs: 2_000,
      clock: () => nowMs,
    });

    // Acquired -> concurrent in_flight -> completed -> duplicate completed
    expect(store.tryStart("evt_1")).toBe("acquired");
    expect(store.tryStart("evt_1")).toBe("in_flight");
    store.markCompleted("evt_1");
    expect(store.tryStart("evt_1")).toBe("completed");
    expect(store.completedCount).toBe(1);
    expect(store.inFlightCount).toBe(0);

    // Failed handler releases lock -> retry acquires immediately
    expect(store.tryStart("evt_fail")).toBe("acquired");
    store.release("evt_fail");
    expect(store.tryStart("evt_fail")).toBe("acquired");
    store.markCompleted("evt_fail");

    // Fill maxEntries (3) with completed items -> oldest completed evicted in O(1) for new event
    expect(store.tryStart("evt_3")).toBe("acquired");
    store.markCompleted("evt_3");
    expect(store.size).toBe(3);

    expect(store.tryStart("evt_4")).toBe("acquired");
    expect(store.size).toBe(3);
    // evt_1 was the oldest completed and evicted
    expect(store.completedCount).toBe(2);
    expect(store.inFlightCount).toBe(1);

    // When all maxEntries are actively in_flight, store fails closed with "overloaded"
    expect(store.tryStart("evt_5")).toBe("acquired");
    expect(store.tryStart("evt_6")).toBe("acquired");
    expect(store.inFlightCount).toBe(3);
    expect(store.tryStart("evt_7")).toBe("overloaded");
    expect(store.size).toBe(3);

    // After inFlightTtlMs (2000ms) elapses, stale in-flight locks expire cleanly
    nowMs += 2_001;
    expect(store.tryStart("evt_4")).toBe("acquired");
    expect(store.inFlightCount).toBe(1);

    // Verify default monotonic performance.now() constructor works cleanly without custom clock
    const defaultStore = new InMemoryWebhookDedupStore();
    expect(defaultStore.tryStart("evt_mono")).toBe("acquired");
    defaultStore.markCompleted("evt_mono");
    expect(defaultStore.tryStart("evt_mono")).toBe("completed");
  });

  it("builds immutable RFC 9457 ProblemDetails objects with canonical type URIs", () => {
    const inFlight = buildWebhookProblemDetails("event_in_flight");
    expect(inFlight).toEqual({
      type: "https://paymos.io/docs/errors/codes#event_in_flight",
      title: "Service Unavailable",
      status: 503,
      detail: "Webhook event is already being processed; retry shortly.",
      code: "event_in_flight",
    });

    const envMismatch = buildWebhookProblemDetails("environment_mismatch");
    expect(envMismatch).toEqual({
      type: "https://paymos.io/docs/errors/codes#environment_mismatch",
      title: "Forbidden",
      status: 403,
      detail:
        "Webhook secret or event environment does not match the configured Paymos environment.",
      code: "environment_mismatch",
    });
  });
});
