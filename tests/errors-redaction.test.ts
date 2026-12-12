import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  PaymosApiError,
  PaymosMoleculerError,
  buildApiError,
  mapErrorToPaymosMoleculerError,
  redactSecrets,
  redactValue,
  safeJsonParse,
  sanitizeHeaders,
  stripControlChars,
  toAsciiLowerCase,
} from "../src/index.js";

describe("Hardened Wave-16 secret redactor, control-char stripping & prototype safety", () => {
  it("redacts verbatim Paymos credentials and HMAC-SHA256 Authorization tokens", () => {
    const raw =
      "Failed: pk_live_abc12345 rk_test_xyz98765 sk_live_supersecret999 whsec_rotSecret42 HMAC-SHA256 pk_live_abc12345:sigBase64==";
    const cleaned = redactSecrets(raw);
    expect(cleaned).not.toContain("pk_live_abc12345");
    expect(cleaned).not.toContain("rk_test_xyz98765");
    expect(cleaned).not.toContain("sk_live_supersecret999");
    expect(cleaned).not.toContain("whsec_rotSecret42");
    expect(cleaned).not.toContain("sigBase64==");
    expect(cleaned).toContain("HMAC-SHA256 [REDACTED]");
  });

  it("redacts JSON \\uXXXX, \\u{...}, \\xXX, slash-escaped \\/, and multi-level percent-encoded secrets", () => {
    const secret = "sk_live_Sec/Ret+99";
    const jsonUnicode = '{"err":"\\u0073\\u006b_live_Sec\\/Ret+99"}';
    const multiEncoded = "url=%2573%256b_live_Sec%252FRet%252B99";
    const hexEscaped = "x=\\x73\\x6b_live_Sec/Ret+99";
    const bracedUnicode = "u=\\u{73}\\u{6b}_live_Sec/Ret+99";
    const nestedBackslash = "n=\\u005cu0073\\u005cu006b_live_Sec/Ret+99";

    for (const sample of [jsonUnicode, multiEncoded, hexEscaped, bracedUnicode, nestedBackslash]) {
      const redacted = redactSecrets(sample, [secret]);
      expect(redacted).not.toContain("Sec");
      expect(redacted).not.toContain("Ret+99");
      expect(redacted).toContain("[REDACTED]");
    }

    // Valid JSON escapes outside the secret remain valid parseable JSON.
    const parsed = JSON.parse(redactSecrets(jsonUnicode, [secret])) as { err: string };
    expect(parsed.err).toBe("[REDACTED]");
  });

  it("uses ASCII-only lowercasing so Turkish dotted 'İ' (U+0130) never causes span offset drift", () => {
    const secret = "sk_live_Turkish/Drift+42";
    // Lowercased percent-encoding (%2f, %2b) forces case-insensitive substring span matching.
    const encoded = encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    // Repeated Turkish 'İ' before an encoded secret would shift indices under String.prototype.toLowerCase().
    const payload = `İstanbul İİİİİ ${encoded} trailing`;
    const redacted = redactSecrets(payload, [secret]);

    expect(toAsciiLowerCase("İstanbul ABC")).toBe("İstanbul abc");
    expect(toAsciiLowerCase("İstanbul ABC").length).toBe("İstanbul ABC".length);
    expect(redacted).toBe("İstanbul İİİİİ [REDACTED] trailing");
    expect(redacted).not.toContain("Turkish");
    expect(redacted).not.toContain("Drift");

    // Also verify RFC 3986 percent-encoded exclamation mark (%21) after Turkish 'İ'
    const bangSecret = "sk_live_Bang!42";
    const bangPayload = `İİİİİ sk_live_Bang%2142 end`;
    expect(redactSecrets(bangPayload, [bangSecret])).toBe("İİİİİ [REDACTED] end");
  });

  it("strips C0, DEL, C1, and U+2028/U+2029 control characters and treats escaped controls as boundaries", () => {
    const dirty = "line1\r\n\u001b[31m\u007f\u009b2J\u2028\u2029line2";
    expect(stripControlChars(dirty)).toBe("line1[31m2Jline2");

    const boundaryAttack = "prefix\\u009bsk_live_Boundary999\\u2028whsec_LineSep888%0ark_live_Pct777";
    const redacted = redactSecrets(boundaryAttack);
    expect(redacted).not.toContain("Boundary999");
    expect(redacted).not.toContain("LineSep888");
    expect(redacted).not.toContain("Pct777");
    expect(redacted).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
  });

  it("preserves benign identifier substrings like foo_whsec_bar", () => {
    expect(redactSecrets("field foo_whsec_bar is ok")).toBe("field foo_whsec_bar is ok");
  });

  it("executes in strictly linear time on pathological backslash runs (zero O(N^2) ReDoS)", () => {
    const huge = `${"\\".repeat(50_000)}u0073k_live_FastCheck123`;
    const started = performance.now();
    const redacted = redactSecrets(huge);
    const elapsedMs = performance.now() - started;

    expect(elapsedMs).toBeLessThan(250);
    expect(redacted).not.toContain("FastCheck123");
  });

  it("sanitizes sensitive HTTP headers without mutating benign headers", () => {
    const headers = new Headers({
      Authorization: "HMAC-SHA256 pk_live_abc:sig==",
      "X-Webhook-Signature": "t=1700000000,v1=abcd",
      "X-Custom-Secret": "top-secret",
      "Content-Type": "application/json",
    });
    const safe = sanitizeHeaders(headers, ["top-secret"]);
    expect(safe.get("authorization")).toBe("[REDACTED]");
    expect(safe.get("x-webhook-signature")).toBe("[REDACTED]");
    expect(safe.get("x-custom-secret")).toBe("[REDACTED]");
    expect(safe.get("content-type")).toBe("application/json");
  });

  it("strips __proto__, constructor, and prototype via safeJsonParse without polluting Object.prototype", () => {
    const malicious =
      '{"ok":1,"__proto__":{"polluted":true},"constructor":{"prototype":{"evil":true}},"nested":{"__proto__":{"deep":1},"prototype":{"p":2},"value":"clean"}}';
    const parsed = safeJsonParse<Record<string, unknown>>(malicious);

    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).evil).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(parsed, "__proto__")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(parsed, "constructor")).toBe(false);
    expect(parsed.ok).toBe(1);

    const nested = parsed.nested as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(nested, "__proto__")).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(nested, "prototype")).toBe(false);
    expect(nested.value).toBe("clean");
  });

  it("scrubs PaymosMoleculerError message, nested circular data, JSON, inspect, and RFC 9457 output", () => {
    const cyclic: Record<string, unknown> = {
      detail: "leaked sk_live_CycleSecret99",
      apiKey: "pk_live_HiddenKey11",
      nested: { webhookSecret: "whsec_Nested999" },
    };
    cyclic.self = cyclic;

    const err = new PaymosMoleculerError("Failed with pk_live_HiddenKey11\r\n", {
      code: 503,
      type: "PAYMOS_WEBHOOK_EVENT_IN_FLIGHT",
      retryable: true,
      problemCode: "event_in_flight",
      data: cyclic,
      secrets: ["sk_live_CycleSecret99"],
    });

    expect(err.code).toBe(503);
    expect(err.retryable).toBe(true);
    expect(err.message).not.toContain("pk_live_HiddenKey11");
    expect(err.message).not.toContain("\r");

    const serialized = JSON.stringify(err) + inspect(err);
    expect(serialized).not.toContain("pk_live_HiddenKey11");
    expect(serialized).not.toContain("sk_live_CycleSecret99");
    expect(serialized).not.toContain("whsec_Nested999");

    const problem = err.toProblemDetails();
    expect(problem).toEqual({
      type: "https://paymos.io/docs/errors/codes#event_in_flight",
      title: "Service Unavailable",
      status: 503,
      detail: err.message,
      code: "event_in_flight",
    });

    expect(redactValue({ token: "a", safe: "ok" })).toEqual({ token: "a", safe: "ok" });
  });

  it("maps upstream PaymosApiError and unknown exceptions without leaking raw err.message", () => {
    const apiErr = buildApiError(
      409,
      JSON.stringify({
        type: "https://paymos.io/docs/errors/codes#conflict",
        title: "Conflict",
        status: 409,
        detail: "Internal SQL stack with sk_live_SensitiveDetail999",
        code: "conflict",
      }),
      new Headers({ "retry-after": "10" }),
      ["sk_live_SensitiveDetail999"],
    );
    expect(apiErr).toBeInstanceOf(PaymosApiError);
    expect(apiErr.rawBody).not.toContain("sk_live_SensitiveDetail999");

    const moleculerErr = mapErrorToPaymosMoleculerError(apiErr);
    expect(moleculerErr.code).toBe(409);
    expect(moleculerErr.type).toBe("PAYMOS_CONFLICT");
    expect(moleculerErr.retryable).toBe(false);
    expect(moleculerErr.message).toBe("Paymos resource conflict.");
    expect(moleculerErr.message).not.toContain("Internal SQL");

    const unknownMapped = mapErrorToPaymosMoleculerError(
      new Error("ECONNREFUSED postgres://admin:secret@10.0.0.5/db"),
    );
    expect(unknownMapped.code).toBe(500);
    expect(unknownMapped.message).toBe("Paymos service encountered an internal error.");
    expect(unknownMapped.message).not.toContain("postgres://");
  });
});
