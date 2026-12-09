import { canonicalizeJcs } from "./jcs.js";
import { containsSecretOrCanary, redactText } from "./redact.js";

export const ATTESTATION_SCHEMA_VERSION = "tinlab.attestation/v1";
export const ATTESTATION_JWS_FORMAT = "tinlab-jws-v1";
export const ATTESTATION_JWS_TYP = "tinlab-attestation+jwt";
export const DEFAULT_ATTESTATION_ISSUER = "https://tinlab.dev";
export const MAX_ATTESTATION_BYTES = 1024 * 1024;
export const MAX_JWKS_BYTES = 256 * 1024;
export const MAX_JWS_SIGNATURES = 16;

const ATTESTATION_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const SHA256_PREFIXED_RE = /^sha256:[a-f0-9]{64}$/;
const BASE64URL_CHARS_RE = /^[A-Za-z0-9_-]+={0,2}$/;
const UNPAD_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export interface AttestationTestResult {
  conformanceId: string;
  scenarioId: string;
  specVersion: string;
  passed: boolean;
  detail: string;
}

export interface AttestationPayload {
  schemaVersion: string;
  attestationId: string;
  subjectOrigin: string;
  suiteVersion: string;
  specVersions: string[];
  manifestSha256?: string;
  issuedAt: string;
  expiresAt: string;
  passedCount: number;
  failedCount: number;
  results: AttestationTestResult[];
  issuer: string;
}

export interface JwsProtectedHeader {
  alg: string;
  typ?: string;
  kid?: string;
}

export interface SignedAttestationDocument {
  format: string;
  payload: AttestationPayload;
  protectedHeaderB64: string;
  payloadB64: string;
  signatureB64: string;
}

export interface JwkKey {
  kty: string;
  crv: string;
  x: string;
  kid: string;
  alg?: string;
  use?: string;
  revoked?: boolean;
}

export interface JwksDocument {
  keys: JwkKey[];
  revokedKids?: string[];
}

export interface AttestationVerifyOptions {
  nowUnixSecs?: number;
  clockSkewSecs?: number;
  expectedOrigin?: string;
  expectedIssuer?: string;
  maxAgeSecs?: number;
  requiredConformanceIds?: readonly string[];
}

export interface AttestationVerificationResult {
  valid: boolean;
  signatureValid: boolean;
  format: string;
  keyId?: string;
  alg?: string;
  typ?: string;
  keyRevoked: boolean;
  expired: boolean;
  notYetValid: boolean;
  schemaVersion?: string;
  attestationId?: string;
  subjectOrigin?: string;
  issuer?: string;
  suiteVersion?: string;
  manifestSha256?: string;
  issuedAt?: string;
  expiresAt?: string;
  passedCount?: number;
  failedCount?: number;
  payload?: AttestationPayload;
  errors: string[];
  warnings: string[];
}

export type AttestationInput = string | SignedAttestationDocument | Record<string, unknown>;
export type JwksInput = string | JwksDocument;

interface ParsedSignatureCandidate {
  protectedB64: string;
  signatureB64: string;
}

interface ParsedDocument {
  format: string;
  payloadB64: string;
  inlinePayloadVal?: Record<string, unknown>;
  signatures: ParsedSignatureCandidate[];
}

interface ValidatedJwks {
  keys: JwkKey[];
  revokedKids: string[];
}

function emptyResult(format = "unknown"): AttestationVerificationResult {
  return {
    valid: false,
    signatureValid: false,
    format,
    keyRevoked: false,
    expired: false,
    notYetValid: false,
    errors: [],
    warnings: [],
  };
}

function finalizeScrubbed(result: AttestationVerificationResult): AttestationVerificationResult {
  result.errors = result.errors.map((err) => redactText(err));
  result.warnings = result.warnings.map((warn) => redactText(warn));
  return result;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

function daysFromCivil(year: number, month: number, day: number): number {
  const y = year - (month <= 2 ? 1 : 0);
  const era = Math.floor((y >= 0 ? y : y - 399) / 400);
  const yoe = y - era * 400;
  const mAdj = month + (month > 2 ? -3 : 9);
  const doy = Math.floor((153 * mAdj + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146_097 + doe - 719_468;
}

function parseAsciiInt(slice: string): number | null {
  if (!/^\d+$/.test(slice)) {
    return null;
  }
  const value = Number.parseInt(slice, 10);
  return Number.isSafeInteger(value) ? value : null;
}

/**
 * Parses an RFC 3339 / ISO-8601 UTC (or explicit offset) timestamp into Unix epoch seconds.
 * Rejects invalid calendar dates (e.g. `2023-02-29`) and pre-1970 timestamps.
 */
export function parseIso8601UnixSecs(input: string): number {
  const s = input.trim();
  if (!/^[\x20-\x7e]+$/.test(s)) {
    throw new Error(`ISO-8601 timestamp '${s}' contains non-ASCII characters`);
  }
  if (
    s.length < 20 ||
    s.charAt(4) !== "-" ||
    s.charAt(7) !== "-" ||
    (s.charAt(10) !== "T" && s.charAt(10) !== "t") ||
    s.charAt(13) !== ":" ||
    s.charAt(16) !== ":"
  ) {
    throw new Error(`ISO-8601 timestamp '${s}' must use YYYY-MM-DDTHH:MM:SSZ format`);
  }

  const year = parseAsciiInt(s.slice(0, 4));
  const month = parseAsciiInt(s.slice(5, 7));
  const day = parseAsciiInt(s.slice(8, 10));
  const hour = parseAsciiInt(s.slice(11, 13));
  const minute = parseAsciiInt(s.slice(14, 16));
  const second = parseAsciiInt(s.slice(17, 19));

  if (
    year === null ||
    month === null ||
    day === null ||
    hour === null ||
    minute === null ||
    second === null ||
    year < 1970 ||
    year > 9999 ||
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new Error(`ISO-8601 timestamp '${s}' contains out-of-range calendar fields`);
  }

  let idx = 19;
  if (s.charAt(idx) === ".") {
    idx += 1;
    const fracStart = idx;
    while (idx < s.length && /^\d$/.test(s.charAt(idx))) {
      idx += 1;
    }
    const fracLen = idx - fracStart;
    if (fracLen === 0 || fracLen > 9) {
      throw new Error(`ISO-8601 timestamp '${s}' has invalid fractional seconds`);
    }
  }

  const tz = s.slice(idx);
  let offsetSecs = 0;
  if (tz === "Z" || tz === "z") {
    offsetSecs = 0;
  } else if (tz.length === 6 && (tz.startsWith("+") || tz.startsWith("-")) && tz.charAt(3) === ":") {
    const tzH = parseAsciiInt(tz.slice(1, 3));
    const tzM = parseAsciiInt(tz.slice(4, 6));
    if (tzH === null || tzM === null || tzH > 23 || tzM > 59) {
      throw new Error(`ISO-8601 timestamp '${s}' has out-of-range timezone offset '${tz}'`);
    }
    const mag = tzH * 3600 + tzM * 60;
    offsetSecs = tz.startsWith("-") ? -mag : mag;
  } else {
    throw new Error(`ISO-8601 timestamp '${s}' must end with Z or +-HH:MM`);
  }

  const days = daysFromCivil(year, month, day);
  const secsOfDay = hour * 3600 + minute * 60 + second;
  const epoch = days * 86_400 + secsOfDay - offsetSecs;
  if (epoch < 0) {
    throw new Error(`ISO-8601 timestamp '${s}' precedes Unix epoch`);
  }
  return epoch;
}

export function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> | null {
  const trimmed = input.trim();
  if (!trimmed || !BASE64URL_CHARS_RE.test(trimmed)) {
    return null;
  }
  const hasPad = trimmed.includes("=");
  if (hasPad && trimmed.length % 4 !== 0) {
    return null;
  }
  const unpadded = trimmed.replace(/=+$/, "");
  if (unpadded.includes("=")) {
    return null;
  }
  const mod = unpadded.length % 4;
  if (mod === 1) {
    return null;
  }
  const padLen = mod === 0 ? 0 : 4 - mod;
  const standard = `${unpadded.replace(/-/g, "+").replace(/_/g, "/")}${"=".repeat(padLen)}`;
  try {
    const binary = globalThis.atob(standard);
    const out = new Uint8Array(new ArrayBuffer(binary.length));
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function isValidHttpsOrigin(origin: string): boolean {
  if (!origin.startsWith("https://")) {
    return false;
  }
  const rest = origin.slice("https://".length);
  if (!rest || /[/?#@\s]/.test(rest)) {
    return false;
  }
  try {
    const parsed = new URL(origin);
    return (
      parsed.protocol === "https:" &&
      parsed.username === "" &&
      parsed.password === "" &&
      parsed.origin === origin
    );
  } catch {
    return false;
  }
}

function normalizeExpectedOrigin(input: string, label: string): string {
  const trimmed = input.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} '${trimmed}' is not a valid URL origin`);
  }
  if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
    throw new Error(`${label} '${trimmed}' must be an https:// origin without credentials`);
  }
  return parsed.origin;
}

function requiredNonEmptyString(val: unknown, field: string): string {
  if (typeof val !== "string" || val.trim() === "") {
    throw new Error(`missing or empty string field '${field}'`);
  }
  return val.trim();
}

function parsePublicJwks(rawInput: JwksInput): ValidatedJwks {
  let raw: unknown;
  if (typeof rawInput === "string") {
    if (utf8Encoder.encode(rawInput).byteLength > MAX_JWKS_BYTES) {
      throw new Error(`JWKS document exceeds ${MAX_JWKS_BYTES} byte limit`);
    }
    try {
      raw = JSON.parse(rawInput);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "parse error";
      throw new Error(`invalid JWKS JSON: ${msg}`);
    }
  } else {
    const serialized = JSON.stringify(rawInput);
    if (utf8Encoder.encode(serialized).byteLength > MAX_JWKS_BYTES) {
      throw new Error(`JWKS document exceeds ${MAX_JWKS_BYTES} byte limit`);
    }
    raw = rawInput;
  }

  if (!isPlainObject(raw)) {
    throw new Error("JWKS document root must be a JSON object");
  }
  if (!Array.isArray(raw.keys)) {
    throw new Error("JWKS document missing 'keys' array");
  }
  if (raw.keys.length === 0) {
    throw new Error("JWKS 'keys' array is empty");
  }

  const keys: JwkKey[] = [];
  for (let i = 0; i < raw.keys.length; i += 1) {
    const item = raw.keys[i];
    if (!isPlainObject(item)) {
      throw new Error(`JWKS keys[${i}] must be a JSON object`);
    }
    if (Object.prototype.hasOwnProperty.call(item, "d")) {
      throw new Error(`JWKS keys[${i}] contains forbidden private key material 'd'`);
    }
    const kty = requiredNonEmptyString(item.kty, `keys[${i}].kty`);
    const crv = requiredNonEmptyString(item.crv, `keys[${i}].crv`);
    const x = requiredNonEmptyString(item.x, `keys[${i}].x`);
    const kid = requiredNonEmptyString(item.kid, `keys[${i}].kid`);
    if (item.alg !== undefined && typeof item.alg !== "string") {
      throw new Error(`JWKS keys[${i}].alg must be a string`);
    }
    if (item.use !== undefined && typeof item.use !== "string") {
      throw new Error(`JWKS keys[${i}].use must be a string`);
    }
    if (item.revoked !== undefined && typeof item.revoked !== "boolean") {
      throw new Error(`JWKS keys[${i}].revoked must be a boolean`);
    }
    keys.push({
      kty,
      crv,
      x,
      kid,
      ...(typeof item.alg === "string" ? { alg: item.alg } : {}),
      ...(typeof item.use === "string" ? { use: item.use } : {}),
      ...(typeof item.revoked === "boolean" ? { revoked: item.revoked } : {}),
    });
  }

  const revokedKids: string[] = [];
  if (raw.revokedKids !== undefined) {
    if (!Array.isArray(raw.revokedKids)) {
      throw new Error("JWKS 'revokedKids' must be an array of strings");
    }
    for (let i = 0; i < raw.revokedKids.length; i += 1) {
      const entry = raw.revokedKids[i];
      if (typeof entry !== "string") {
        throw new Error(`JWKS revokedKids[${i}] must be a string`);
      }
      const trimmedEntry = entry.trim();
      if (trimmedEntry) {
        revokedKids.push(trimmedEntry);
      }
    }
  }

  return { keys, revokedKids };
}

function parseCompactJws(trimmed: string): ParsedDocument {
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    throw new Error(
      "compact JWS attestation must contain exactly 3 non-empty dot-separated segments",
    );
  }
  const [protectedB64, payloadB64, signatureB64] = parts;
  if (protectedB64 === undefined || payloadB64 === undefined || signatureB64 === undefined) {
    throw new Error("compact JWS attestation is malformed");
  }
  return {
    format: "compact-jws",
    payloadB64,
    signatures: [{ protectedB64, signatureB64 }],
  };
}

function parseTinlabJwsEnvelope(obj: Record<string, unknown>): ParsedDocument {
  if (obj.format !== undefined && obj.format !== ATTESTATION_JWS_FORMAT) {
    throw new Error(`unsupported attestation format (expected '${ATTESTATION_JWS_FORMAT}')`);
  }
  const protectedB64 = requiredNonEmptyString(obj.protectedHeaderB64, "protectedHeaderB64");
  const payloadB64 = requiredNonEmptyString(obj.payloadB64, "payloadB64");
  const signatureB64 = requiredNonEmptyString(obj.signatureB64, "signatureB64");
  if (!isPlainObject(obj.payload)) {
    throw new Error("tinlab-jws-v1 document missing object 'payload'");
  }
  return {
    format: ATTESTATION_JWS_FORMAT,
    payloadB64,
    inlinePayloadVal: obj.payload,
    signatures: [{ protectedB64, signatureB64 }],
  };
}

function parseStandardJwsJson(obj: Record<string, unknown>, payloadStr: string): ParsedDocument {
  const trimmedPayload = payloadStr.trim();
  if (!trimmedPayload) {
    throw new Error("JWS JSON 'payload' string is empty");
  }
  if (Array.isArray(obj.signatures)) {
    if (obj.signatures.length === 0) {
      throw new Error("JWS JSON 'signatures' array is empty");
    }
    if (obj.signatures.length > MAX_JWS_SIGNATURES) {
      throw new Error(`JWS JSON 'signatures' exceeds maximum of ${MAX_JWS_SIGNATURES}`);
    }
    const signatures: ParsedSignatureCandidate[] = [];
    for (let i = 0; i < obj.signatures.length; i += 1) {
      const entry = obj.signatures[i];
      if (!isPlainObject(entry)) {
        throw new Error(`signatures[${i}] must be an object`);
      }
      signatures.push({
        protectedB64: requiredNonEmptyString(entry.protected, `signatures[${i}].protected`),
        signatureB64: requiredNonEmptyString(entry.signature, `signatures[${i}].signature`),
      });
    }
    return {
      format: "jws-json",
      payloadB64: trimmedPayload,
      signatures,
    };
  }

  if (Object.prototype.hasOwnProperty.call(obj, "protected") || Object.prototype.hasOwnProperty.call(obj, "signature")) {
    return {
      format: "jws-json-flattened",
      payloadB64: trimmedPayload,
      signatures: [
        {
          protectedB64: requiredNonEmptyString(obj.protected, "protected"),
          signatureB64: requiredNonEmptyString(obj.signature, "signature"),
        },
      ],
    };
  }

  throw new Error("unrecognized attestation document structure");
}

function parseAttestationObject(obj: Record<string, unknown>): ParsedDocument {
  if (
    Object.prototype.hasOwnProperty.call(obj, "protectedHeaderB64") ||
    Object.prototype.hasOwnProperty.call(obj, "payloadB64") ||
    Object.prototype.hasOwnProperty.call(obj, "signatureB64")
  ) {
    return parseTinlabJwsEnvelope(obj);
  }
  if (typeof obj.payload === "string") {
    return parseStandardJwsJson(obj, obj.payload);
  }
  if (obj.attestation !== undefined) {
    if (typeof obj.attestation === "string") {
      return parseCompactJws(obj.attestation.trim());
    }
    if (isPlainObject(obj.attestation)) {
      const inner = obj.attestation;
      if (
        Object.prototype.hasOwnProperty.call(inner, "protectedHeaderB64") ||
        Object.prototype.hasOwnProperty.call(inner, "payloadB64") ||
        Object.prototype.hasOwnProperty.call(inner, "signatureB64")
      ) {
        return parseTinlabJwsEnvelope(inner);
      }
      if (typeof inner.payload === "string") {
        return parseStandardJwsJson(inner, inner.payload);
      }
    }
  }
  throw new Error("unrecognized attestation document structure");
}

function parseAttestationDocument(input: AttestationInput): ParsedDocument {
  if (typeof input === "string") {
    if (utf8Encoder.encode(input).byteLength > MAX_ATTESTATION_BYTES) {
      throw new Error(`attestation document exceeds ${MAX_ATTESTATION_BYTES} byte limit`);
    }
    const trimmed = input.trim();
    if (!trimmed) {
      throw new Error("attestation document is empty");
    }
    if (!trimmed.startsWith("{")) {
      return parseCompactJws(trimmed);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "parse error";
      throw new Error(`invalid attestation JSON document: ${msg}`);
    }
    if (!isPlainObject(parsed)) {
      throw new Error("attestation JSON root must be an object");
    }
    return parseAttestationObject(parsed);
  }

  if (!isPlainObject(input)) {
    throw new Error("attestation document must be a JSON object or compact JWS string");
  }
  const serialized = JSON.stringify(input);
  if (utf8Encoder.encode(serialized).byteLength > MAX_ATTESTATION_BYTES) {
    throw new Error(`attestation document exceeds ${MAX_ATTESTATION_BYTES} byte limit`);
  }
  return parseAttestationObject(input as Record<string, unknown>);
}

async function importEd25519VerifyingKey(jwk: JwkKey): Promise<CryptoKey> {
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
    throw new Error(
      `unsupported JWK key type '${jwk.kty}/${jwk.crv}' for kid '${jwk.kid}': expected OKP/Ed25519`,
    );
  }
  if (jwk.alg !== undefined && jwk.alg !== "EdDSA") {
    throw new Error(`JWK alg '${jwk.alg}' for kid '${jwk.kid}' does not allow EdDSA`);
  }
  if (jwk.use !== undefined && jwk.use !== "sig") {
    throw new Error(`JWK use '${jwk.use}' for kid '${jwk.kid}' is not 'sig'`);
  }

  const xBytes = decodeBase64Url(jwk.x);
  if (!xBytes) {
    throw new Error(`JWK public key 'x' for kid '${jwk.kid}' is invalid base64url`);
  }
  if (xBytes.byteLength !== 32) {
    throw new Error(
      `Ed25519 public key 'x' for kid '${jwk.kid}' must be 32 bytes, got ${xBytes.byteLength}`,
    );
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto API is unavailable in this runtime");
  }

  try {
    return await subtle.importKey(
      "jwk",
      {
        kty: "OKP",
        crv: "Ed25519",
        x: jwk.x.trim(),
      },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch {
    throw new Error(`invalid Ed25519 public key point for kid '${jwk.kid}'`);
  }
}

async function verifySingleSignature(
  candidate: ParsedSignatureCandidate,
  payloadB64: string,
  jwks: ValidatedJwks,
  res: AttestationVerificationResult,
): Promise<{ ok: true } | { ok: false; error: string }> {
  if (
    !UNPAD_BASE64URL_RE.test(candidate.protectedB64) ||
    !UNPAD_BASE64URL_RE.test(payloadB64) ||
    !UNPAD_BASE64URL_RE.test(candidate.signatureB64)
  ) {
    return { ok: false, error: "JWS compact segments must use unpadded base64url characters" };
  }
  const headerBytes = decodeBase64Url(candidate.protectedB64);
  if (!headerBytes) {
    return { ok: false, error: "JWS protected header is not valid base64url" };
  }

  let headerText: string;
  try {
    headerText = utf8Decoder.decode(headerBytes);
  } catch {
    return { ok: false, error: "JWS protected header is not valid UTF-8" };
  }

  let headerVal: unknown;
  try {
    headerVal = JSON.parse(headerText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "parse error";
    return { ok: false, error: `JWS protected header is not valid JSON: ${msg}` };
  }
  if (!isPlainObject(headerVal)) {
    return { ok: false, error: "JWS protected header must be a JSON object" };
  }

  if (typeof headerVal.alg !== "string") {
    return { ok: false, error: "JWS protected header missing string 'alg'" };
  }
  if (headerVal.crit !== undefined) {
    return { ok: false, error: "JWS protected header 'crit' extensions are not supported" };
  }
  if (headerVal.b64 === false) {
    return { ok: false, error: "JWS unencoded payload ('b64': false) is not supported" };
  }
  if (headerVal.typ !== undefined && typeof headerVal.typ !== "string") {
    return { ok: false, error: "JWS protected header 'typ' must be a string" };
  }
  if (headerVal.kid !== undefined && typeof headerVal.kid !== "string") {
    return { ok: false, error: "JWS protected header 'kid' must be a string" };
  }

  res.alg = headerVal.alg;
  res.typ = headerVal.typ;
  res.keyId = headerVal.kid;

  if (headerVal.alg !== "EdDSA") {
    return {
      ok: false,
      error: `unsupported JWS alg '${headerVal.alg}': only 'EdDSA' is permitted`,
    };
  }

  if (headerVal.typ === undefined) {
    return {
      ok: false,
      error: `JWS protected header missing required typ '${ATTESTATION_JWS_TYP}'`,
    };
  }
  if (headerVal.typ !== ATTESTATION_JWS_TYP) {
    return {
      ok: false,
      error: `unsupported JWS typ '${headerVal.typ}': expected '${ATTESTATION_JWS_TYP}'`,
    };
  }

  const kid = typeof headerVal.kid === "string" ? headerVal.kid.trim() : "";
  if (!kid) {
    return { ok: false, error: "JWS protected header missing required 'kid'" };
  }

  if (jwks.revokedKids.includes(kid)) {
    res.keyRevoked = true;
    return { ok: false, error: `signing key '${kid}' is listed in JWKS revokedKids` };
  }

  const jwk = jwks.keys.find((k) => k.kid === kid);
  if (!jwk) {
    return { ok: false, error: `unknown signing key kid '${kid}' in JWKS` };
  }
  if (jwk.revoked === true) {
    res.keyRevoked = true;
    return { ok: false, error: `signing key '${kid}' is marked revoked in JWKS` };
  }

  let verifyingKey: CryptoKey;
  try {
    verifyingKey = await importEd25519VerifyingKey(jwk);
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "invalid Ed25519 JWK" };
  }

  const sigBytes = decodeBase64Url(candidate.signatureB64);
  if (!sigBytes) {
    return { ok: false, error: "JWS signature is not valid base64url" };
  }
  if (sigBytes.byteLength !== 64) {
    return {
      ok: false,
      error: `Ed25519 signature must be exactly 64 bytes, got ${sigBytes.byteLength}`,
    };
  }

  const signingInputStr = `${candidate.protectedB64}.${payloadB64}`;
  const signingInput = utf8Encoder.encode(signingInputStr);
  try {
    const valid = await globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      verifyingKey,
      sigBytes,
      signingInput,
    );
    if (!valid) {
      return { ok: false, error: `Ed25519 signature verification failed for kid '${kid}'` };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: `Ed25519 signature verification failed for kid '${kid}'` };
  }
}

function decodeAndVerifyPayload(doc: ParsedDocument): AttestationPayload {
  const payloadBytes = decodeBase64Url(doc.payloadB64);
  if (!payloadBytes) {
    throw new Error("JWS payloadB64 is not valid base64url");
  }

  let payloadStr: string;
  try {
    payloadStr = utf8Decoder.decode(payloadBytes);
  } catch {
    throw new Error("JWS payloadB64 did not decode to valid UTF-8");
  }

  let decodedVal: unknown;
  try {
    decodedVal = JSON.parse(payloadStr);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "parse error";
    throw new Error(`decoded JWS payload is not valid JSON: ${msg}`);
  }
  if (!isPlainObject(decodedVal)) {
    throw new Error("decoded JWS payload must be a JSON object");
  }

  const canonicalFromB64 = canonicalizeJcs(decodedVal);
  if (canonicalFromB64 !== payloadStr) {
    throw new Error("payloadB64 is not canonical RFC 8785 JCS JSON");
  }

  if (doc.inlinePayloadVal !== undefined) {
    const canonicalInline = canonicalizeJcs(doc.inlinePayloadVal);
    if (canonicalInline !== payloadStr) {
      throw new Error(
        "envelope payload does not match canonical RFC 8785 JCS of signed payloadB64",
      );
    }
  }

  return parseAttestationPayloadObject(decodedVal);
}

function parseAttestationPayloadObject(obj: Record<string, unknown>): AttestationPayload {
  const schemaVersion = requiredNonEmptyString(obj.schemaVersion, "payload.schemaVersion");
  const attestationId = requiredNonEmptyString(obj.attestationId, "payload.attestationId");
  const subjectOrigin = requiredNonEmptyString(obj.subjectOrigin, "payload.subjectOrigin");
  const suiteVersion = requiredNonEmptyString(obj.suiteVersion, "payload.suiteVersion");
  const issuedAt = requiredNonEmptyString(obj.issuedAt, "payload.issuedAt");
  const expiresAt = requiredNonEmptyString(obj.expiresAt, "payload.expiresAt");
  const issuer = requiredNonEmptyString(obj.issuer, "payload.issuer");

  if (!Array.isArray(obj.specVersions)) {
    throw new Error("invalid AttestationPayload schema: specVersions must be an array");
  }
  const specVersions: string[] = [];
  for (let i = 0; i < obj.specVersions.length; i += 1) {
    const v = obj.specVersions[i];
    if (typeof v !== "string") {
      throw new Error(`invalid AttestationPayload schema: specVersions[${i}] must be a string`);
    }
    specVersions.push(v);
  }

  let manifestSha256: string | undefined;
  if (obj.manifestSha256 !== undefined && obj.manifestSha256 !== null) {
    if (typeof obj.manifestSha256 !== "string") {
      throw new Error("invalid AttestationPayload schema: manifestSha256 must be a string");
    }
    manifestSha256 = obj.manifestSha256;
  }

  if (
    typeof obj.passedCount !== "number" ||
    !Number.isInteger(obj.passedCount) ||
    obj.passedCount < 0 ||
    typeof obj.failedCount !== "number" ||
    !Number.isInteger(obj.failedCount) ||
    obj.failedCount < 0
  ) {
    throw new Error("invalid AttestationPayload schema: passedCount/failedCount must be non-negative integers");
  }

  if (!Array.isArray(obj.results)) {
    throw new Error("invalid AttestationPayload schema: results must be an array");
  }
  const results: AttestationTestResult[] = [];
  for (let i = 0; i < obj.results.length; i += 1) {
    const item = obj.results[i];
    if (!isPlainObject(item)) {
      throw new Error(`invalid AttestationPayload schema: results[${i}] must be an object`);
    }
    if (
      typeof item.conformanceId !== "string" ||
      typeof item.scenarioId !== "string" ||
      typeof item.specVersion !== "string" ||
      typeof item.passed !== "boolean" ||
      typeof item.detail !== "string"
    ) {
      throw new Error(
        `invalid AttestationPayload schema: results[${i}] requires conformanceId, scenarioId, specVersion, passed, detail`,
      );
    }
    results.push({
      conformanceId: item.conformanceId,
      scenarioId: item.scenarioId,
      specVersion: item.specVersion,
      passed: item.passed,
      detail: item.detail,
    });
  }

  return {
    schemaVersion,
    attestationId,
    subjectOrigin,
    suiteVersion,
    specVersions,
    ...(manifestSha256 !== undefined ? { manifestSha256 } : {}),
    issuedAt,
    expiresAt,
    passedCount: obj.passedCount,
    failedCount: obj.failedCount,
    results,
    issuer,
  };
}

function validatePayloadClaims(
  payload: AttestationPayload,
  options: AttestationVerifyOptions | undefined,
  res: AttestationVerificationResult,
): void {
  if (payload.schemaVersion !== ATTESTATION_SCHEMA_VERSION) {
    res.errors.push(
      `unsupported schemaVersion '${payload.schemaVersion}': expected '${ATTESTATION_SCHEMA_VERSION}'`,
    );
  }

  if (!ATTESTATION_ID_RE.test(payload.attestationId)) {
    res.errors.push("attestationId is empty or invalid");
  }

  if (!isValidHttpsOrigin(payload.subjectOrigin)) {
    res.errors.push(
      `subjectOrigin '${payload.subjectOrigin}' must be an https:// origin without path/query/credentials`,
    );
  }

  if (!isValidHttpsOrigin(payload.issuer)) {
    res.errors.push(`issuer '${payload.issuer}' must be an https:// origin`);
  }

  if (payload.suiteVersion.trim() === "") {
    res.errors.push("suiteVersion must not be empty");
  }

  if (payload.specVersions.length === 0 || payload.specVersions.some((v) => v.trim() === "")) {
    res.errors.push("specVersions must contain at least one non-empty revision");
  }

  if (payload.manifestSha256 !== undefined && !SHA256_PREFIXED_RE.test(payload.manifestSha256)) {
    res.errors.push(`manifestSha256 '${payload.manifestSha256}' must match sha256:<64-hex>`);
  }

  let issuedSecs: number | null = null;
  let expiresSecs: number | null = null;
  try {
    issuedSecs = parseIso8601UnixSecs(payload.issuedAt);
  } catch (err) {
    res.errors.push(`invalid issuedAt: ${err instanceof Error ? err.message : "invalid timestamp"}`);
  }
  try {
    expiresSecs = parseIso8601UnixSecs(payload.expiresAt);
  } catch (err) {
    res.errors.push(`invalid expiresAt: ${err instanceof Error ? err.message : "invalid timestamp"}`);
  }

  if (options?.nowUnixSecs !== undefined) {
    if (
      typeof options.nowUnixSecs !== "number" ||
      !Number.isFinite(options.nowUnixSecs) ||
      options.nowUnixSecs < 0 ||
      options.nowUnixSecs > Number.MAX_SAFE_INTEGER
    ) {
      res.errors.push("invalid nowUnixSecs verification constraint");
      return;
    }
  }

  const nowSecs =
    options?.nowUnixSecs !== undefined
      ? Math.floor(options.nowUnixSecs)
      : Math.floor(Date.now() / 1000);
  const skew =
    options?.clockSkewSecs !== undefined && Number.isFinite(options.clockSkewSecs)
      ? Math.max(0, Math.floor(options.clockSkewSecs))
      : 0;

  if (issuedSecs !== null && expiresSecs !== null) {
    if (expiresSecs < issuedSecs) {
      res.errors.push("expiresAt precedes issuedAt");
    }
    if (nowSecs + skew < issuedSecs) {
      res.notYetValid = true;
      res.errors.push(`attestation is not yet valid (issuedAt: ${payload.issuedAt})`);
    }
    if (nowSecs > expiresSecs + skew) {
      res.expired = true;
      res.errors.push(`attestation expired at ${payload.expiresAt}`);
    }
    if (options?.maxAgeSecs !== undefined) {
      if (!Number.isFinite(options.maxAgeSecs) || options.maxAgeSecs < 0) {
        res.errors.push("invalid maxAgeSecs verification constraint");
      } else if (nowSecs >= issuedSecs && nowSecs - issuedSecs > options.maxAgeSecs) {
        res.errors.push(
          `attestation age (${nowSecs - issuedSecs}s) exceeds maxAgeSecs (${options.maxAgeSecs}s)`,
        );
      }
    }
  }

  if (payload.results.length === 0) {
    res.errors.push("attestation payload results[] must not be empty");
  }
  if (payload.passedCount === 0) {
    res.errors.push("attestation payload passedCount must be greater than zero");
  }

  const actualPassed = payload.results.filter((r) => r.passed).length;
  const actualFailed = payload.results.length - actualPassed;
  if (actualPassed !== payload.passedCount || actualFailed !== payload.failedCount) {
    res.errors.push(
      `result count mismatch: payload declares passedCount=${payload.passedCount} failedCount=${payload.failedCount}, but results[] has passed=${actualPassed} failed=${actualFailed}`,
    );
  }
  if (payload.failedCount > 0 || actualFailed > 0) {
    res.errors.push(
      `attestation contains failing conformance checks (failedCount=${payload.failedCount})`,
    );
  }

  for (let i = 0; i < payload.results.length; i += 1) {
    const item = payload.results[i];
    if (
      !item ||
      item.conformanceId.trim() === "" ||
      item.scenarioId.trim() === "" ||
      item.specVersion.trim() === ""
    ) {
      res.errors.push(`results[${i}] missing conformanceId, scenarioId, or specVersion`);
    }
  }

  if (options?.expectedOrigin !== undefined) {
    try {
      const expectedOrigin = normalizeExpectedOrigin(options.expectedOrigin, "expectedOrigin");
      if (payload.subjectOrigin !== expectedOrigin) {
        res.errors.push(
          `subjectOrigin '${payload.subjectOrigin}' does not match expected origin '${expectedOrigin}'`,
        );
      }
    } catch (err) {
      res.errors.push(err instanceof Error ? err.message : "invalid expectedOrigin");
    }
  }

  if (options?.expectedIssuer !== undefined) {
    try {
      const expectedIssuer = normalizeExpectedOrigin(options.expectedIssuer, "expectedIssuer");
      if (payload.issuer !== expectedIssuer) {
        res.errors.push(
          `issuer '${payload.issuer}' does not match expected issuer '${expectedIssuer}'`,
        );
      }
    } catch (err) {
      res.errors.push(err instanceof Error ? err.message : "invalid expectedIssuer");
    }
  }

  if (options?.requiredConformanceIds && options.requiredConformanceIds.length > 0) {
    for (const reqId of options.requiredConformanceIds) {
      const matched = payload.results.some((r) => r.conformanceId === reqId && r.passed);
      if (!matched) {
        res.errors.push(`attestation missing passing required conformanceId '${reqId}'`);
      }
    }
  }
}

function scrubPayloadDetails(payload: AttestationPayload): {
  payload: AttestationPayload;
  hadSecret: boolean;
} {
  let hadSecret = false;
  const scrubbedResults = payload.results.map((item) => {
    if (containsSecretOrCanary(item.detail)) {
      hadSecret = true;
      return { ...item, detail: redactText(item.detail) };
    }
    return item;
  });
  return {
    payload: { ...payload, results: scrubbedResults },
    hadSecret,
  };
}

/**
 * Verifies a signed TinLab attestation (`tinlab-jws-v1`, compact JWS, or JWS JSON) offline
 * using WebCrypto Ed25519 + RFC 8785 canonical JCS validation.
 *
 * Fails closed on oversized inputs, private key material (`d`) in JWKS, non-`EdDSA` algorithms
 * (including `alg: "none"`), `typ` mismatch, unknown or revoked keys, tampered/non-canonical
 * payloads, expired or future timestamps, `failedCount > 0`, origin/issuer mismatches, or
 * missing required conformance IDs.
 */
export async function verifyAttestation(
  docOrCompact: AttestationInput,
  jwksInput: JwksInput,
  options?: AttestationVerifyOptions,
): Promise<AttestationVerificationResult> {
  const res = emptyResult();

  let jwks: ValidatedJwks;
  try {
    jwks = parsePublicJwks(jwksInput);
  } catch (err) {
    res.errors.push(err instanceof Error ? err.message : "invalid JWKS");
    return finalizeScrubbed(res);
  }

  let parsedDoc: ParsedDocument;
  try {
    parsedDoc = parseAttestationDocument(docOrCompact);
  } catch (err) {
    res.errors.push(err instanceof Error ? err.message : "invalid attestation document");
    return finalizeScrubbed(res);
  }
  res.format = parsedDoc.format;

  const candidateErrors: string[] = [];
  for (const candidate of parsedDoc.signatures) {
    const outcome = await verifySingleSignature(candidate, parsedDoc.payloadB64, jwks, res);
    if (outcome.ok) {
      res.signatureValid = true;
      break;
    }
    candidateErrors.push(outcome.error);
  }

  if (!res.signatureValid) {
    res.errors.push(...candidateErrors);
    return finalizeScrubbed(res);
  }

  let payload: AttestationPayload;
  try {
    payload = decodeAndVerifyPayload(parsedDoc);
  } catch (err) {
    res.errors.push(err instanceof Error ? err.message : "invalid attestation payload");
    return finalizeScrubbed(res);
  }

  validatePayloadClaims(payload, options, res);

  const { payload: scrubbedPayload, hadSecret } = scrubPayloadDetails(payload);
  if (hadSecret) {
    res.warnings.push(
      "Sensitive secret or canary signature was redacted from attestation result details",
    );
  }

  res.schemaVersion = scrubbedPayload.schemaVersion;
  res.attestationId = scrubbedPayload.attestationId;
  res.subjectOrigin = scrubbedPayload.subjectOrigin;
  res.issuer = scrubbedPayload.issuer;
  res.suiteVersion = scrubbedPayload.suiteVersion;
  if (scrubbedPayload.manifestSha256 !== undefined) {
    res.manifestSha256 = scrubbedPayload.manifestSha256;
  }
  res.issuedAt = scrubbedPayload.issuedAt;
  res.expiresAt = scrubbedPayload.expiresAt;
  res.passedCount = scrubbedPayload.passedCount;
  res.failedCount = scrubbedPayload.failedCount;
  res.payload = scrubbedPayload;

  res.valid =
    res.signatureValid &&
    !res.keyRevoked &&
    !res.expired &&
    !res.notYetValid &&
    res.errors.length === 0;

  return finalizeScrubbed(res);
}
