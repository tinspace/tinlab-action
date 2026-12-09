/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) implementation with zero dependencies.
 */

export class JcsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JcsError";
  }
}

function assertWellFormedUtf16(value: string): void {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new JcsError("Unpaired UTF-16 high surrogate is not allowed in RFC 8785 JCS.");
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new JcsError("Unpaired UTF-16 low surrogate is not allowed in RFC 8785 JCS.");
    }
  }
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i += 1) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) {
      return ca < cb ? -1 : 1;
    }
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

export const MAX_JCS_DEPTH = 64;
export const MAX_JCS_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;

function writeCanonical(value: unknown, seen: WeakSet<object>, depth = 0): string {
  if (depth > MAX_JCS_DEPTH) {
    throw new JcsError(`RFC 8785 JCS maximum nesting depth (${MAX_JCS_DEPTH}) exceeded.`);
  }
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new JcsError("JSON number must be finite for RFC 8785 JCS.");
    }
    if (Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new JcsError(
        `JSON number magnitude exceeds RFC 8785 safe integer limit (${Number.MAX_SAFE_INTEGER}).`,
      );
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    assertWellFormedUtf16(value);
    return JSON.stringify(value);
  }
  if (typeof value !== "object") {
    throw new JcsError(`Unsupported value type '${typeof value}' in RFC 8785 JCS.`);
  }

  const objRef = value as object;
  if (seen.has(objRef)) {
    throw new JcsError("Cyclic object reference is not allowed in RFC 8785 JCS.");
  }
  seen.add(objRef);

  try {
    if (Array.isArray(value)) {
      const parts: string[] = [];
      for (const item of value) {
        parts.push(writeCanonical(item, seen, depth + 1));
      }
      return `[${parts.join(",")}]`;
    }

    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort(compareUtf16CodeUnits);

    const entries: string[] = [];
    for (const key of keys) {
      assertWellFormedUtf16(key);
      entries.push(`${JSON.stringify(key)}:${writeCanonical(record[key], seen, depth + 1)}`);
    }
    return `{${entries.join(",")}}`;
  } finally {
    seen.delete(objRef);
  }
}

/**
 * Serializes a JSON value deterministically according to RFC 8785 (JCS).
 * Rejects non-finite numbers (`NaN`, `Infinity`), cyclic references, deep nesting, and unpaired surrogates.
 */
export function canonicalizeJcs(value: unknown): string {
  return writeCanonical(value, new WeakSet<object>(), 0);
}

/**
 * Computes `"sha256:<64-lowercase-hex>"` over the RFC 8785 canonical JSON representation.
 */
export async function sha256JcsPrefixed(value: unknown): Promise<string> {
  const canonical = canonicalizeJcs(value);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return `sha256:${hex}`;
}
