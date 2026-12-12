const DANGEROUS_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Verifies that a JS string contains no unpaired UTF-16 surrogates, so UTF-8 encoding is lossless.
 */
export function isWellFormedUtf8String(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return false;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** Counts Unicode scalar values (code points) in a string, handling surrogate pairs safely. */
export function countUnicodeScalars(value: string): number {
  let count = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      }
    }
    count += 1;
  }
  return count;
}

/**
 * Prototype-pollution-safe `JSON.parse` reviver that strips `__proto__`, `constructor`,
 * and `prototype` keys at every nesting level.
 */
export function safeJsonReviver(key: string, value: unknown): unknown {
  if (DANGEROUS_JSON_KEYS.has(key)) {
    return undefined;
  }
  return value;
}

/**
 * Parses a JSON string using {@link safeJsonReviver} so attacker-controlled payloads
 * containing `__proto__`, `constructor`, or `prototype` keys can never pollute prototypes.
 */
export function safeJsonParse<T = unknown>(text: string): T {
  return JSON.parse(text, safeJsonReviver) as T;
}
