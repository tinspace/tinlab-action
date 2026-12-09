import { redactText } from "./redact.js";
import {
  type AttestationInput,
  type AttestationVerificationResult,
  type JwksInput,
  MAX_ATTESTATION_BYTES,
  MAX_JWKS_BYTES,
  verifyAttestation,
} from "./verify.js";

export type TrustGateMode = "fail_closed" | "audit_only";

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface TrustGateAuditEvent {
  origin: string;
  url?: string;
  result: AttestationVerificationResult;
  error: TrustGateError;
}

export interface TrustGateOptions {
  jwks?: JwksInput;
  jwksUrl?: string;
  jwksTtlMs?: number;
  attestations?: Record<string, AttestationInput> | ReadonlyMap<string, AttestationInput>;
  attestationResolver?: (
    origin: string,
    context: { signal?: AbortSignal },
  ) => Promise<AttestationInput | null | undefined>;
  discoverWellKnown?: boolean;
  wellKnownPath?: string;
  discoveryFetch?: FetchLike;
  requiredIssuer?: string;
  requiredConformanceIds?: readonly string[];
  maxAgeSecs?: number;
  clockSkewSecs?: number;
  nowUnixSecs?: number | (() => number);
  mode?: TrustGateMode;
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
  onAuditWarn?: (event: TrustGateAuditEvent) => void;
}

export interface TrustGate {
  verifyOrigin(origin: string, doc?: AttestationInput): Promise<AttestationVerificationResult>;
  assertOrigin(origin: string, doc?: AttestationInput): Promise<AttestationVerificationResult>;
  wrapFetch(fetchImpl?: FetchLike): FetchLike;
}

export class TrustGateError extends Error {
  readonly code: string;
  readonly origin: string;
  readonly verification?: AttestationVerificationResult;

  constructor(
    code: string,
    message: string,
    origin: string,
    verification?: AttestationVerificationResult,
  ) {
    super(redactText(message));
    this.name = "TrustGateError";
    this.code = code;
    this.origin = redactText(origin);
    if (verification !== undefined) {
      this.verification = verification;
    }
  }
}

const DEFAULT_WELL_KNOWN_PATH = "/.well-known/tinlab-attestation.json";
const DEFAULT_JWKS_TTL_MS = 300_000;
const DEFAULT_TIMEOUT_MS = 10_000;
const BLOCKED_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".arpa", ".onion"];
const utf8Encoder = new TextEncoder();

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

function parseCanonicalIpv4(input: string): number | null {
  const parts = input.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let value = 0;
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

function isBlockedIpv4Int(ip: number): boolean {
  const unsigned = ip >>> 0;
  const a = (unsigned >>> 24) & 0xff;
  const b = (unsigned >>> 16) & 0xff;
  const c = (unsigned >>> 8) & 0xff;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 192 && b === 31 && c === 196) ||
    (a === 192 && b === 52 && c === 193) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 175 && c === 48) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

function parseIpv6(input: string): bigint | null {
  if (!input || input.includes("%") || /[\s\u0000-\u001F\u007F]/.test(input)) {
    return null;
  }
  const lower = input.toLowerCase();
  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }
  const parseSegmentList = (segment: string, isTail: boolean): number[] | null => {
    if (segment === "") {
      return [];
    }
    const tokens = segment.split(":");
    const hextets: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (!token) {
        return null;
      }
      if (token.includes(".")) {
        if (!isTail || i !== tokens.length - 1) {
          return null;
        }
        const ipv4 = parseCanonicalIpv4(token);
        if (ipv4 === null) {
          return null;
        }
        hextets.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) {
          return null;
        }
        hextets.push(Number.parseInt(token, 16));
      }
    }
    return hextets;
  };
  let allHextets: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseSegmentList(doubleColonParts[0] ?? "", true);
    if (!parsed || parsed.length !== 8) {
      return null;
    }
    allHextets = parsed;
  } else {
    const head = parseSegmentList(doubleColonParts[0] ?? "", false);
    const tail = parseSegmentList(doubleColonParts[1] ?? "", true);
    if (!head || !tail) {
      return null;
    }
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) {
      return null;
    }
    allHextets = [...head, ...new Array<number>(missing).fill(0), ...tail];
  }
  let result = 0n;
  for (const h of allHextets) {
    result = (result << 16n) | BigInt(h);
  }
  return result;
}

function isBlockedIpv6BigInt(ip: bigint): boolean {
  const h0 = Number((ip >> 112n) & 0xffffn);
  const h1 = Number((ip >> 96n) & 0xffffn);
  const h2 = Number((ip >> 80n) & 0xffffn);
  const h3 = Number((ip >> 64n) & 0xffffn);
  const h4 = Number((ip >> 48n) & 0xffffn);
  const h5 = Number((ip >> 32n) & 0xffffn);

  if (ip === 0n || ip === 1n) {
    return true;
  }
  // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (h0 === 0x0064 && h1 === 0xff9b && ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001)) {
    return true;
  }
  // Discard-Only 100::/64
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) {
    return true;
  }
  // Teredo 2001::/32 and Documentation 2001:db8::/32
  if (h0 === 0x2001 && (h1 === 0 || h1 === 0x0db8)) {
    return true;
  }
  // Documentation 3fff::/20
  if (h0 === 0x3fff && (h1 & 0xf000) === 0) {
    return true;
  }
  // ULA fc00::/7, Link-local fe80::/10, Deprecated site-local fec0::/10, Multicast ff00::/8
  if ((h0 & 0xfe00) === 0xfc00 || (h0 & 0xffc0) === 0xfe80 || (h0 & 0xffc0) === 0xfec0 || (h0 & 0xff00) === 0xff00) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible)
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && (h5 === 0xffff || h5 === 0)) {
    return isBlockedIpv4Int(Number(ip & 0xffff_ffffn) >>> 0);
  }
  // 2002::/16 (6to4)
  if (h0 === 0x2002) {
    return isBlockedIpv4Int(Number((ip >> 80n) & 0xffff_ffffn) >>> 0);
  }
  return false;
}

function isBlockedIpv6Literal(hostname: string): boolean {
  if (!hostname.startsWith("[") || !hostname.endsWith("]")) {
    return false;
  }
  const parsed = parseIpv6(hostname.slice(1, -1));
  return parsed === null ? true : isBlockedIpv6BigInt(parsed);
}

function isBlockedTargetHost(hostname: string): boolean {
  const lower = hostname.replace(/\.+$/, "").toLowerCase();
  if (!lower || BLOCKED_HOST_SUFFIXES.some((s) => lower === s.slice(1) || lower.endsWith(s))) {
    return true;
  }
  if (lower === "169.254.169.254" || lower === "metadata.google.internal") {
    return true;
  }
  if (/^\d+$/.test(lower) || /^0x[0-9a-f]+$/i.test(lower)) {
    return true;
  }
  const labels = lower.split(".");
  if (labels.length > 0 && labels.every((label) => /^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(label))) {
    const ipv4 = parseCanonicalIpv4(lower);
    return ipv4 === null ? true : isBlockedIpv4Int(ipv4);
  }
  if (isBlockedIpv6Literal(lower)) {
    return true;
  }
  return false;
}

function parseSafeTargetUrl(rawUrl: string, allowInsecureHttp: boolean): URL {
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    throw new TrustGateError("INVALID_URL", `Invalid target URL: ${redactText(rawUrl)}`, "");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new TrustGateError("INVALID_URL", `Invalid target URL: ${redactText(rawUrl)}`, "");
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new TrustGateError(
      "URL_CREDENTIALS_FORBIDDEN",
      `URL must not contain embedded credentials: ${redactText(rawUrl)}`,
      parsed.origin,
    );
  }

  const loopback = isLoopbackHost(parsed.hostname);
  if (!(allowInsecureHttp && loopback) && isBlockedTargetHost(parsed.hostname)) {
    throw new TrustGateError(
      "BLOCKED_HOST",
      `Refusing request to blocked or non-public host '${parsed.hostname}'`,
      parsed.origin,
    );
  }

  if (parsed.protocol === "https:") {
    return parsed;
  }

  if (parsed.protocol === "http:" && allowInsecureHttp && loopback) {
    return parsed;
  }

  throw new TrustGateError(
    "UNSAFE_PROTOCOL",
    `Unsupported or insecure URL protocol '${parsed.protocol}' for '${parsed.origin}' (HTTPS required)`,
    parsed.origin,
  );
}

function extractRequestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

async function fetchTextLimited(
  url: URL,
  fetchImpl: FetchLike,
  maxBytes: number,
  timeoutMs: number,
): Promise<string> {
  const controller = timeoutMs > 0 ? new AbortController() : undefined;
  const timer =
    controller !== undefined ? setTimeout(() => controller.abort(), timeoutMs) : undefined;

  try {
    const response = await fetchImpl(url.toString(), {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      ...(controller ? { signal: controller.signal } : {}),
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} from ${url.origin}${url.pathname}`);
    }

    const contentLength = response.headers.get("content-length");
    if (contentLength && /^\d+$/.test(contentLength) && Number(contentLength) > maxBytes) {
      await response.body?.cancel?.().catch(() => {});
      throw new Error(`response from ${url.origin}${url.pathname} exceeds ${maxBytes} byte limit`);
    }

    if (!response.body) {
      const bodyText = await response.text();
      if (utf8Encoder.encode(bodyText).byteLength > maxBytes) {
        throw new Error(`response from ${url.origin}${url.pathname} exceeds ${maxBytes} byte limit`);
      }
      return bodyText;
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`response from ${url.origin}${url.pathname} exceeds ${maxBytes} byte limit`);
        }
        chunks.push(value);
      }
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(merged);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function lookupStaticAttestation(
  attestations: TrustGateOptions["attestations"],
  origin: string,
): AttestationInput | undefined {
  if (!attestations) {
    return undefined;
  }
  const matchOrigin = (candidate: string): boolean => {
    if (candidate === origin) {
      return true;
    }
    try {
      return new URL(candidate).origin === origin;
    } catch {
      return false;
    }
  };
  if (attestations instanceof Map) {
    const direct = attestations.get(origin);
    if (direct !== undefined) {
      return direct;
    }
    for (const [k, v] of attestations.entries()) {
      if (matchOrigin(k)) {
        return v;
      }
    }
    return undefined;
  }
  const mapObj = attestations as ReadonlyMap<string, AttestationInput>;
  if (typeof mapObj.get === "function") {
    return mapObj.get(origin);
  }
  const record = attestations as Record<string, AttestationInput>;
  if (Object.prototype.hasOwnProperty.call(record, origin)) {
    return record[origin];
  }
  for (const [k, v] of Object.entries(record)) {
    if (matchOrigin(k)) {
      return v;
    }
  }
  return undefined;
}

function classifyFailureCode(result: AttestationVerificationResult): string {
  if (result.keyRevoked) {
    return "KEY_REVOKED";
  }
  if (result.expired) {
    return "ATTESTATION_EXPIRED";
  }
  if (result.notYetValid) {
    return "ATTESTATION_NOT_YET_VALID";
  }
  if (!result.signatureValid) {
    return "INVALID_SIGNATURE";
  }
  return "ATTESTATION_INVALID";
}

function failedVerification(origin: string, message: string): AttestationVerificationResult {
  return {
    valid: false,
    signatureValid: false,
    format: "unknown",
    keyRevoked: false,
    expired: false,
    notYetValid: false,
    subjectOrigin: origin,
    errors: [redactText(message)],
    warnings: [],
  };
}

/**
 * Creates a fail-closed (or audit-only) TinLab Trust Gate that verifies origin attestations
 * before outbound requests are permitted.
 */
export function createTrustGate(options: TrustGateOptions): TrustGate {
  const mode: TrustGateMode = options.mode ?? "fail_closed";
  const allowInsecureHttp = options.allowInsecureHttp ?? false;
  const timeoutMs =
    options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const jwksTtlMs =
    options.jwksTtlMs !== undefined && Number.isFinite(options.jwksTtlMs) && options.jwksTtlMs >= 0
      ? options.jwksTtlMs
      : DEFAULT_JWKS_TTL_MS;
  const wellKnownPath = options.wellKnownPath ?? DEFAULT_WELL_KNOWN_PATH;
  const hasExplicitAttestationSource =
    options.attestations !== undefined || options.attestationResolver !== undefined;
  const discoverWellKnown = options.discoverWellKnown ?? !hasExplicitAttestationSource;

  let cachedJwks: { value: string; expiresAtMs: number } | null = null;
  let jwksInflight: Promise<string> | null = null;

  const getNowUnixSecs = (): number => {
    const raw =
      typeof options.nowUnixSecs === "function"
        ? options.nowUnixSecs()
        : options.nowUnixSecs !== undefined
          ? options.nowUnixSecs
          : Date.now() / 1000;
    if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0 || raw > Number.MAX_SAFE_INTEGER) {
      throw new TrustGateError("INVALID_CLOCK", "nowUnixSecs must be a finite non-negative timestamp", "");
    }
    return Math.floor(raw);
  };

  const getDiscoveryFetch = (): FetchLike => {
    const fn = options.discoveryFetch ?? globalThis.fetch;
    if (typeof fn !== "function") {
      throw new Error("No fetch implementation available for Trust Gate discovery");
    }
    return fn;
  };

  const resolveJwks = async (): Promise<JwksInput> => {
    if (options.jwks !== undefined) {
      return options.jwks;
    }
    if (!options.jwksUrl) {
      throw new Error("TrustGate requires either 'jwks' or 'jwksUrl'");
    }
    const nowMs = getNowUnixSecs() * 1000;
    if (cachedJwks !== null && nowMs < cachedJwks.expiresAtMs) {
      return cachedJwks.value;
    }
    if (jwksInflight !== null) {
      return jwksInflight;
    }

    const parsedJwksUrl = parseSafeTargetUrl(options.jwksUrl, allowInsecureHttp);
    jwksInflight = fetchTextLimited(parsedJwksUrl, getDiscoveryFetch(), MAX_JWKS_BYTES, timeoutMs)
      .then((text) => {
        cachedJwks = { value: text, expiresAtMs: getNowUnixSecs() * 1000 + jwksTtlMs };
        return text;
      })
      .finally(() => {
        jwksInflight = null;
      });
    return jwksInflight;
  };

  const resolveAttestationForOrigin = async (origin: string): Promise<AttestationInput | null> => {
    const staticDoc = lookupStaticAttestation(options.attestations, origin);
    if (staticDoc !== undefined) {
      return staticDoc;
    }

    if (options.attestationResolver) {
      const controller = timeoutMs > 0 ? new AbortController() : undefined;
      const timer =
        controller !== undefined ? setTimeout(() => controller.abort(), timeoutMs) : undefined;
      try {
        const resolved = await options.attestationResolver(origin, {
          ...(controller ? { signal: controller.signal } : {}),
        });
        if (resolved !== undefined && resolved !== null) {
          return resolved;
        }
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
      return null;
    }

    if (discoverWellKnown) {
      const wellKnownUrl = new URL(wellKnownPath.startsWith("/") ? wellKnownPath : `/${wellKnownPath}`, origin);
      const parsedWellKnown = parseSafeTargetUrl(wellKnownUrl.toString(), allowInsecureHttp);
      return fetchTextLimited(parsedWellKnown, getDiscoveryFetch(), MAX_ATTESTATION_BYTES, timeoutMs);
    }

    return null;
  };

  const verifyOrigin = async (
    rawOrigin: string,
    doc?: AttestationInput,
  ): Promise<AttestationVerificationResult> => {
    let parsedOriginUrl: URL;
    try {
      parsedOriginUrl = parseSafeTargetUrl(rawOrigin, allowInsecureHttp);
    } catch (err) {
      if (err instanceof TrustGateError) {
        return failedVerification(err.origin, err.message);
      }
      return failedVerification("", err instanceof Error ? err.message : "invalid origin");
    }
    const origin = parsedOriginUrl.origin;

    let jwks: JwksInput;
    try {
      jwks = await resolveJwks();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "failed to load JWKS";
      return failedVerification(origin, `failed to resolve JWKS: ${msg}`);
    }

    let attestationDoc: AttestationInput | null = doc ?? null;
    if (attestationDoc === null) {
      try {
        attestationDoc = await resolveAttestationForOrigin(origin);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "failed to resolve attestation";
        return failedVerification(origin, `failed to resolve attestation for '${origin}': ${msg}`);
      }
    }

    if (attestationDoc === null) {
      return failedVerification(origin, `no attestation found for origin '${origin}'`);
    }

    return verifyAttestation(attestationDoc, jwks, {
      nowUnixSecs: getNowUnixSecs(),
      expectedOrigin: origin,
      ...(options.clockSkewSecs !== undefined ? { clockSkewSecs: options.clockSkewSecs } : {}),
      ...(options.requiredIssuer !== undefined ? { expectedIssuer: options.requiredIssuer } : {}),
      ...(options.maxAgeSecs !== undefined ? { maxAgeSecs: options.maxAgeSecs } : {}),
      ...(options.requiredConformanceIds !== undefined
        ? { requiredConformanceIds: options.requiredConformanceIds }
        : {}),
    });
  };

  const enforceOrigin = async (
    rawOrigin: string,
    doc?: AttestationInput,
    targetUrlForAudit?: string,
  ): Promise<AttestationVerificationResult> => {
    const result = await verifyOrigin(rawOrigin, doc);
    if (result.valid) {
      return result;
    }

    const originForErr = result.subjectOrigin ?? redactText(rawOrigin);
    const code = classifyFailureCode(result);
    const summary = result.errors.join("; ") || "attestation verification failed";
    const err = new TrustGateError(
      code,
      `TrustGate blocked '${originForErr}': ${summary}`,
      originForErr,
      result,
    );

    if (mode === "audit_only") {
      options.onAuditWarn?.({
        origin: originForErr,
        ...(targetUrlForAudit !== undefined ? { url: redactText(targetUrlForAudit) } : {}),
        result,
        error: err,
      });
      return result;
    }

    throw err;
  };

  const assertOrigin = async (
    origin: string,
    doc?: AttestationInput,
  ): Promise<AttestationVerificationResult> => enforceOrigin(origin, doc);

  const wrapFetch = (fetchImpl?: FetchLike): FetchLike => {
    const transport = fetchImpl ?? globalThis.fetch;
    if (typeof transport !== "function") {
      throw new Error("wrapFetch requires a fetch function or globalThis.fetch");
    }

    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const rawUrl = extractRequestUrl(input);
      const parsedUrl = parseSafeTargetUrl(rawUrl, allowInsecureHttp);

      await enforceOrigin(parsedUrl.origin, undefined, parsedUrl.toString());
      return transport(input, { ...init, redirect: "error" });
    };
  };

  return {
    verifyOrigin,
    assertOrigin,
    wrapFetch,
  };
}
