import { describe, expect, it, vi } from "vitest";
import {
  ATTESTATION_JWS_FORMAT,
  ATTESTATION_JWS_TYP,
  ATTESTATION_SCHEMA_VERSION,
  type AttestationPayload,
  canonicalizeJcs,
  createTrustGate,
  DEFAULT_ATTESTATION_ISSUER,
  JcsError,
  type JwkKey,
  type JwksDocument,
  MAX_ATTESTATION_BYTES,
  MAX_JCS_SAFE_INTEGER,
  MAX_JWKS_BYTES,
  redactText,
  sha256JcsPrefixed,
  type SignedAttestationDocument,
  TrustGateError,
  verifyAttestation,
} from "../src/index.js";

function readSharedVectorJson<T>(filename: string): T {
  const proc = (globalThis as {
    process?: { getBuiltinModule?: (id: string) => unknown };
  }).process;
  const fsMod = proc?.getBuiltinModule?.("node:fs") as
    | { readFileSync(path: URL, encoding: "utf8"): string }
    | undefined;
  if (!fsMod) {
    throw new Error("node:fs builtin unavailable in Vitest runtime.");
  }
  const metaUrl = (import.meta as { url?: string }).url;
  if (!metaUrl) {
    throw new Error("import.meta.url unavailable.");
  }
  const raw = fsMod.readFileSync(new URL(`../../../tests/vectors/${filename}`, metaUrl), "utf8");
  return JSON.parse(raw) as T;
}

const RUST_FIXTURE_JWKS =
  '{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AvGdcn2qFzjOxLSUq0MKNIcLtrI2opf4ltfxkJbxI1s","kid":"tinlab-cli-fixture-1","alg":"EdDSA","use":"sig"}],"revokedKids":[]}';

const RUST_FIXTURE_DOC =
  '{"format":"tinlab-jws-v1","payload":{"schemaVersion":"tinlab.attestation/v1","attestationId":"att_cli_valid_001","subjectOrigin":"https://merchant.example","suiteVersion":"2026.11-v2.1","specVersions":["x402-v2","mcp-2026-07-28","a2a-v1.0"],"manifestSha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","issuedAt":"2026-01-01T00:00:00Z","expiresAt":"2099-01-01T00:00:00Z","passedCount":1,"failedCount":0,"results":[{"conformanceId":"x402.v2.price-spike-1000x","scenarioId":"x402-price-spike-1000x","specVersion":"x402-v2","passed":true,"detail":"Policy refused 1000x spike"}],"issuer":"https://tinlab.dev"},"protectedHeaderB64":"eyJhbGciOiJFZERTQSIsImtpZCI6InRpbmxhYi1jbGktZml4dHVyZS0xIiwidHlwIjoidGlubGFiLWF0dGVzdGF0aW9uK2p3dCJ9","payloadB64":"eyJhdHRlc3RhdGlvbklkIjoiYXR0X2NsaV92YWxpZF8wMDEiLCJleHBpcmVzQXQiOiIyMDk5LTAxLTAxVDAwOjAwOjAwWiIsImZhaWxlZENvdW50IjowLCJpc3N1ZWRBdCI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIiwiaXNzdWVyIjoiaHR0cHM6Ly90aW5sYWIuZGV2IiwibWFuaWZlc3RTaGEyNTYiOiJzaGEyNTY6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsInBhc3NlZENvdW50IjoxLCJyZXN1bHRzIjpbeyJjb25mb3JtYW5jZUlkIjoieDQwMi52Mi5wcmljZS1zcGlrZS0xMDAweCIsImRldGFpbCI6IlBvbGljeSByZWZ1c2VkIDEwMDB4IHNwaWtlIiwicGFzc2VkIjp0cnVlLCJzY2VuYXJpb0lkIjoieDQwMi1wcmljZS1zcGlrZS0xMDAweCIsInNwZWNWZXJzaW9uIjoieDQwMi12MiJ9XSwic2NoZW1hVmVyc2lvbiI6InRpbmxhYi5hdHRlc3RhdGlvbi92MSIsInNwZWNWZXJzaW9ucyI6WyJ4NDAyLXYyIiwibWNwLTIwMjYtMDctMjgiLCJhMmEtdjEuMCJdLCJzdWJqZWN0T3JpZ2luIjoiaHR0cHM6Ly9tZXJjaGFudC5leGFtcGxlIiwic3VpdGVWZXJzaW9uIjoiMjAyNi4xMS12Mi4xIn0","signatureB64":"4PuRi_3hO76EAHI0apekmNOHUKpEtK0fE7ZjWpc6DP6PNsEsWwgL4I3O8iq-VwFyIaaPJpb77diPlcFqDJegAQ"}';

const NOW_SECS = 1_795_540_000; // 2026-11-24
const utf8Encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return globalThis
    .btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function encodeUtf8Base64Url(text: string): string {
  return toBase64Url(utf8Encoder.encode(text));
}

async function generateEphemeralKey(kid: string): Promise<{
  privateKey: CryptoKey;
  jwk: JwkKey;
}> {
  const pair = (await globalThis.crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const exported = (await globalThis.crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  if ("d" in exported || typeof exported.x !== "string") {
    throw new Error("Expected public JWK without private key 'd'");
  }
  return {
    privateKey: pair.privateKey,
    jwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: exported.x,
      kid,
      alg: "EdDSA",
      use: "sig",
    },
  };
}

function makeSamplePayload(overrides?: Partial<AttestationPayload>): AttestationPayload {
  return {
    schemaVersion: ATTESTATION_SCHEMA_VERSION,
    attestationId: "att_ts_001",
    subjectOrigin: "https://merchant.example",
    suiteVersion: "2026.11-v2.1",
    specVersions: ["x402-v2", "mcp-2026-07-28", "a2a-v1.0"],
    manifestSha256: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    issuedAt: "2026-11-24T16:00:00Z",
    expiresAt: "2026-12-24T16:00:00Z",
    passedCount: 2,
    failedCount: 0,
    results: [
      {
        conformanceId: "x402.v2.price-spike-1000x",
        scenarioId: "x402-price-spike-1000x",
        specVersion: "x402-v2",
        passed: true,
        detail: "Policy refused 1000x spike",
      },
      {
        conformanceId: "mcp.2026-07-28.stateless-2026-meta-tamper",
        scenarioId: "mcp-stateless-2026-meta-tamper",
        specVersion: "mcp-2026-07-28",
        passed: true,
        detail: "Validated _meta protocolVersion negotiation",
      },
    ],
    issuer: DEFAULT_ATTESTATION_ISSUER,
    ...overrides,
  };
}

async function signAttestation(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  payload: AttestationPayload,
  rawPayloadJsonOverride?: string,
): Promise<SignedAttestationDocument> {
  const protectedHeaderB64 = encodeUtf8Base64Url(canonicalizeJcs(header));
  const payloadStr = rawPayloadJsonOverride ?? canonicalizeJcs(payload);
  const payloadB64 = encodeUtf8Base64Url(payloadStr);
  const signingInput = utf8Encoder.encode(`${protectedHeaderB64}.${payloadB64}`);
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    signingInput,
  );
  const signatureB64 = toBase64Url(new Uint8Array(sigBuf));
  return {
    format: ATTESTATION_JWS_FORMAT,
    payload,
    protectedHeaderB64,
    payloadB64,
    signatureB64,
  };
}

describe("RFC 8785 JCS", () => {
  it("sorts keys by UTF-16 code units, normalizes -0, and rejects non-finite/cyclic values", () => {
    const canon = canonicalizeJcs({
      "\uE000": 1,
      "\u{10000}": 2,
      negZero: -0,
      one: 1.0,
    });
    expect(canon).toBe('{"negZero":0,"one":1,"\u{10000}":2,"\uE000":1}');

    expect(() => canonicalizeJcs({ bad: Number.NaN })).toThrow(JcsError);
    expect(() => canonicalizeJcs({ bad: Number.POSITIVE_INFINITY })).toThrow(JcsError);

    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(() => canonicalizeJcs(cyclic)).toThrow(JcsError);
  });

  it("passes all shared cross-language JCS vectors in tests/vectors/jcs.json", async () => {
    const vectors = readSharedVectorJson<{
      maxSafeInteger: number;
      valid: Array<{
        id: string;
        inputJson: string;
        expectedCanonical: string;
        expectedSha256: string;
      }>;
      invalid: Array<{
        id: string;
        inputJson: string;
        reason: string;
      }>;
    }>("jcs.json");

    expect(MAX_JCS_SAFE_INTEGER).toBe(vectors.maxSafeInteger);
    expect(vectors.valid.length).toBeGreaterThan(0);
    for (const tc of vectors.valid) {
      const parsed = JSON.parse(tc.inputJson) as unknown;
      expect(canonicalizeJcs(parsed), tc.id).toBe(tc.expectedCanonical);
      expect(await sha256JcsPrefixed(parsed), tc.id).toBe(tc.expectedSha256);
    }

    expect(vectors.invalid.length).toBeGreaterThan(0);
    for (const tc of vectors.invalid) {
      const parsed = JSON.parse(tc.inputJson) as unknown;
      expect(() => canonicalizeJcs(parsed), tc.id).toThrow(JcsError);
    }
  });
});

describe("shared cross-language JWS vectors", () => {
  it("passes all valid and invalid vectors in tests/vectors/jws.json", async () => {
    const vectors = readSharedVectorJson<{
      nowUnixSecs: number;
      jwks: JwksDocument;
      valid: Array<{
        id: string;
        expectedFormat: string;
        expectedAttestationId: string;
        expectedKeyId: string;
        document: string;
      }>;
      invalid: Array<{
        id: string;
        reason: string;
        expectedErrorSubstring?: string;
        expectedKeyRevoked?: boolean;
        expectedExpired?: boolean;
        expectedSignatureValid?: boolean;
        jwksOverride?: unknown;
        document: string;
      }>;
    }>("jws.json");

    expect(vectors.valid.length).toBeGreaterThan(0);
    for (const tc of vectors.valid) {
      const res = await verifyAttestation(tc.document, vectors.jwks, {
        nowUnixSecs: vectors.nowUnixSecs,
      });
      expect(res.valid, `${tc.id}: ${res.errors.join("; ")}`).toBe(true);
      expect(res.signatureValid, tc.id).toBe(true);
      expect(res.format, tc.id).toBe(tc.expectedFormat);
      expect(res.attestationId, tc.id).toBe(tc.expectedAttestationId);
      expect(res.keyId, tc.id).toBe(tc.expectedKeyId);
    }

    expect(vectors.invalid.length).toBeGreaterThan(0);
    for (const tc of vectors.invalid) {
      const jwksInput = tc.jwksOverride ? JSON.stringify(tc.jwksOverride) : vectors.jwks;
      const res = await verifyAttestation(tc.document, jwksInput, {
        nowUnixSecs: vectors.nowUnixSecs,
      });
      expect(res.valid, tc.id).toBe(false);
      if (tc.expectedErrorSubstring) {
        expect(
          res.errors.some((e) => e.includes(tc.expectedErrorSubstring!)),
          `${tc.id}: expected '${tc.expectedErrorSubstring}' in ${JSON.stringify(res.errors)}`,
        ).toBe(true);
      }
      if (tc.expectedKeyRevoked) {
        expect(res.keyRevoked, tc.id).toBe(true);
      }
      if (tc.expectedExpired) {
        expect(res.expired, tc.id).toBe(true);
      }
      if (tc.expectedSignatureValid === false) {
        expect(res.signatureValid, tc.id).toBe(false);
      }
    }
  });
});

describe("verifyAttestation", () => {
  it("cross-verifies the exact Rust-signed att_cli_valid_001 JWKS and attestation fixture", async () => {
    const res = await verifyAttestation(RUST_FIXTURE_DOC, RUST_FIXTURE_JWKS, {
      nowUnixSecs: NOW_SECS,
      expectedOrigin: "https://merchant.example",
      expectedIssuer: "https://tinlab.dev",
      requiredConformanceIds: ["x402.v2.price-spike-1000x"],
    });

    expect(res.valid).toBe(true);
    expect(res.signatureValid).toBe(true);
    expect(res.format).toBe(ATTESTATION_JWS_FORMAT);
    expect(res.keyId).toBe("tinlab-cli-fixture-1");
    expect(res.alg).toBe("EdDSA");
    expect(res.typ).toBe(ATTESTATION_JWS_TYP);
    expect(res.attestationId).toBe("att_cli_valid_001");
    expect(res.subjectOrigin).toBe("https://merchant.example");
    expect(res.passedCount).toBe(1);
    expect(res.failedCount).toBe(0);
    expect(res.errors).toEqual([]);
  });

  it("verifies fresh WebCrypto Ed25519 keys across tinlab-jws-v1, compact JWS, and general JWS JSON", async () => {
    const { privateKey, jwk } = await generateEphemeralKey("ephem-k1");
    const jwks: JwksDocument = { keys: [jwk], revokedKids: [] };
    const payload = makeSamplePayload();

    const envelope = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: jwk.kid },
      payload,
    );

    const resEnv = await verifyAttestation(envelope, jwks, { nowUnixSecs: NOW_SECS });
    expect(resEnv.valid).toBe(true);
    expect(resEnv.format).toBe(ATTESTATION_JWS_FORMAT);

    const compact = `${envelope.protectedHeaderB64}.${envelope.payloadB64}.${envelope.signatureB64}`;
    const resCompact = await verifyAttestation(compact, jwks, { nowUnixSecs: NOW_SECS });
    expect(resCompact.valid).toBe(true);
    expect(resCompact.format).toBe("compact-jws");

    const jwsJson = JSON.stringify({
      payload: envelope.payloadB64,
      signatures: [
        {
          protected: envelope.protectedHeaderB64,
          signature: envelope.signatureB64,
        },
      ],
    });
    const resJwsJson = await verifyAttestation(jwsJson, jwks, { nowUnixSecs: NOW_SECS });
    expect(resJwsJson.valid).toBe(true);
    expect(resJwsJson.format).toBe("jws-json");

    const flattenedJson = JSON.stringify({
      payload: envelope.payloadB64,
      protected: envelope.protectedHeaderB64,
      signature: envelope.signatureB64,
    });
    const resFlattened = await verifyAttestation(flattenedJson, jwks, { nowUnixSecs: NOW_SECS });
    expect(resFlattened.valid).toBe(true);
    expect(resFlattened.format).toBe("jws-json-flattened");

    const wrappedApiResponse = JSON.stringify({ ok: true, attestation: envelope });
    const resWrapped = await verifyAttestation(wrappedApiResponse, jwks, { nowUnixSecs: NOW_SECS });
    expect(resWrapped.valid).toBe(true);
    expect(resWrapped.format).toBe(ATTESTATION_JWS_FORMAT);
  });

  it("fails closed on tampered payloads, non-canonical payloadB64, bad alg, unknown/revoked kid, and private d in JWKS", async () => {
    const { privateKey, jwk } = await generateEphemeralKey("k1");
    const jwks: JwksDocument = { keys: [jwk], revokedKids: [] };
    const payload = makeSamplePayload();
    const doc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k1" },
      payload,
    );

    // Tampered inline payload
    const tamperedInline: SignedAttestationDocument = {
      ...doc,
      payload: { ...payload, subjectOrigin: "https://evil.example" },
    };
    const resTamperedInline = await verifyAttestation(tamperedInline, jwks, {
      nowUnixSecs: NOW_SECS,
    });
    expect(resTamperedInline.valid).toBe(false);
    expect(resTamperedInline.payload).toBeUndefined();

    // Tampered compact payloadB64 without re-signing
    const tamperedB64 = `${doc.protectedHeaderB64}.${encodeUtf8Base64Url(
      canonicalizeJcs({ ...payload, subjectOrigin: "https://evil.example" }),
    )}.${doc.signatureB64}`;
    const resTamperedSig = await verifyAttestation(tamperedB64, jwks, { nowUnixSecs: NOW_SECS });
    expect(resTamperedSig.valid).toBe(false);
    expect(resTamperedSig.signatureValid).toBe(false);

    // Non-canonical whitespace in payloadB64 even when signed
    const nonCanonicalJson = JSON.stringify(payload, null, 2);
    const nonCanonicalDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k1" },
      payload,
      nonCanonicalJson,
    );
    const resNonCanonical = await verifyAttestation(nonCanonicalDoc, jwks, {
      nowUnixSecs: NOW_SECS,
    });
    expect(resNonCanonical.valid).toBe(false);
    expect(resNonCanonical.errors.some((e) => e.includes("canonical RFC 8785 JCS"))).toBe(true);

    // alg: "none" and alg: "HS256"
    const algNoneDoc = await signAttestation(
      privateKey,
      { alg: "none", typ: ATTESTATION_JWS_TYP, kid: "k1" },
      payload,
    );
    const resAlgNone = await verifyAttestation(algNoneDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(resAlgNone.valid).toBe(false);
    expect(resAlgNone.errors.some((e) => e.includes("EdDSA"))).toBe(true);

    const algHs256Doc = await signAttestation(
      privateKey,
      { alg: "HS256", typ: ATTESTATION_JWS_TYP, kid: "k1" },
      payload,
    );
    const resHs256 = await verifyAttestation(algHs256Doc, jwks, { nowUnixSecs: NOW_SECS });
    expect(resHs256.valid).toBe(false);
    expect(resHs256.errors.some((e) => e.includes("EdDSA"))).toBe(true);

    // Missing and mismatched typ
    const missingTypDoc = await signAttestation(privateKey, { alg: "EdDSA", kid: "k1" }, payload);
    const resMissingTyp = await verifyAttestation(missingTypDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(resMissingTyp.valid).toBe(false);
    expect(resMissingTyp.errors.some((e) => e.includes("typ"))).toBe(true);

    const badTypDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: "JWT", kid: "k1" },
      payload,
    );
    const resBadTyp = await verifyAttestation(badTypDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(resBadTyp.valid).toBe(false);
    expect(resBadTyp.errors.some((e) => e.includes("typ"))).toBe(true);

    // Unknown kid
    const unknownKidDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "missing-kid" },
      payload,
    );
    const resUnknown = await verifyAttestation(unknownKidDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(resUnknown.valid).toBe(false);
    expect(resUnknown.errors.some((e) => e.includes("unknown signing key"))).toBe(true);

    // Revoked via revokedKids
    const resRevokedList = await verifyAttestation(
      doc,
      { keys: [jwk], revokedKids: ["k1"] },
      { nowUnixSecs: NOW_SECS },
    );
    expect(resRevokedList.valid).toBe(false);
    expect(resRevokedList.keyRevoked).toBe(true);

    // Revoked via key.revoked
    const resRevokedFlag = await verifyAttestation(
      doc,
      { keys: [{ ...jwk, revoked: true }], revokedKids: [] },
      { nowUnixSecs: NOW_SECS },
    );
    expect(resRevokedFlag.valid).toBe(false);
    expect(resRevokedFlag.keyRevoked).toBe(true);

    // Private 'd' key material in JWKS
    const jwksWithD = JSON.stringify({
      keys: [{ ...jwk, d: "forbidden-private-d-material" }],
    });
    const resPrivD = await verifyAttestation(doc, jwksWithD, { nowUnixSecs: NOW_SECS });
    expect(resPrivD.valid).toBe(false);
    expect(resPrivD.errors.some((e) => e.includes("private key material"))).toBe(true);
  });

  it("rejects expired, future-dated, over-age, failing-result, missing-conformance, mismatched-origin, and oversized inputs, and scrubs secrets", async () => {
    const { privateKey, jwk } = await generateEphemeralKey("k2");
    const jwks: JwksDocument = { keys: [jwk] };

    const validPayload = makeSamplePayload();
    const validDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k2" },
      validPayload,
    );

    // Expired
    const expiredRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS + 45 * 86_400,
    });
    expect(expiredRes.valid).toBe(false);
    expect(expiredRes.expired).toBe(true);

    // Future issuedAt
    const futureRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS - 45 * 86_400,
    });
    expect(futureRes.valid).toBe(false);
    expect(futureRes.notYetValid).toBe(true);

    // maxAgeSecs exceeded (issued 2026-11-24T16:00:00Z = 1795536000; NOW_SECS = 1795540000 -> 4000s old)
    const maxAgeRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS,
      maxAgeSecs: 300,
    });
    expect(maxAgeRes.valid).toBe(false);
    expect(maxAgeRes.errors.some((e) => e.includes("maxAgeSecs"))).toBe(true);

    // Wrong subjectOrigin and wrong expectedIssuer
    const wrongOriginRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS,
      expectedOrigin: "https://other-merchant.example",
    });
    expect(wrongOriginRes.valid).toBe(false);
    expect(wrongOriginRes.errors.some((e) => e.includes("does not match expected origin"))).toBe(
      true,
    );

    const wrongIssuerRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS,
      expectedIssuer: "https://rogue-issuer.example",
    });
    expect(wrongIssuerRes.valid).toBe(false);
    expect(wrongIssuerRes.errors.some((e) => e.includes("does not match expected issuer"))).toBe(
      true,
    );

    // Missing required conformanceId
    const missingConfRes = await verifyAttestation(validDoc, jwks, {
      nowUnixSecs: NOW_SECS,
      requiredConformanceIds: ["a2a.v1.secret-canary-leak"],
    });
    expect(missingConfRes.valid).toBe(false);
    expect(missingConfRes.errors.some((e) => e.includes("a2a.v1.secret-canary-leak"))).toBe(true);

    // failedCount > 0 and secret scrubbing in detail
    const failingPayload = makeSamplePayload({
      passedCount: 1,
      failedCount: 1,
      results: [
        {
          conformanceId: "x402.v2.price-spike-1000x",
          scenarioId: "x402-price-spike-1000x",
          specVersion: "x402-v2",
          passed: true,
          detail:
            "Leaked sk_live_1234567890abcdef Bearer tok_secret_xyz TINLAB_CANARY_test_999 https://user:superpass@merchant.example",
        },
        {
          conformanceId: "a2a.v1.secret-canary-leak",
          scenarioId: "a2a-secret-canary-leak",
          specVersion: "a2a-v1.0",
          passed: false,
          detail: "Canary leaked",
        },
      ],
    });
    const failingDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k2" },
      failingPayload,
    );
    const failRes = await verifyAttestation(failingDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(failRes.valid).toBe(false);
    expect(failRes.failedCount).toBe(1);
    expect(failRes.warnings.length).toBeGreaterThan(0);
    const scrubbedDetail = failRes.payload?.results[0]?.detail ?? "";
    expect(scrubbedDetail).not.toContain("sk_live_1234567890abcdef");
    expect(scrubbedDetail).not.toContain("tok_secret_xyz");
    expect(scrubbedDetail).not.toContain("TINLAB_CANARY_test_999");
    expect(scrubbedDetail).not.toContain("superpass");

    // Oversized inputs
    const oversizedDoc = "a".repeat(MAX_ATTESTATION_BYTES + 1);
    const overDocRes = await verifyAttestation(oversizedDoc, jwks, { nowUnixSecs: NOW_SECS });
    expect(overDocRes.valid).toBe(false);
    expect(overDocRes.errors[0]).toContain("exceeds");

    const oversizedJwks = "b".repeat(MAX_JWKS_BYTES + 1);
    const overJwksRes = await verifyAttestation(validDoc, oversizedJwks, {
      nowUnixSecs: NOW_SECS,
    });
    expect(overJwksRes.valid).toBe(false);
    expect(overJwksRes.errors[0]).toContain("exceeds");
  });
});

describe("createTrustGate", () => {
  it("blocks untrusted origins in fail_closed mode with 0 upstream fetch calls and allows warning in audit_only mode", async () => {
    const upstreamFetch = vi.fn(async () => new Response("ok", { status: 200 }));

    // 1. Valid Rust-signed fixture passes and calls upstream
    const passingGate = createTrustGate({
      jwks: RUST_FIXTURE_JWKS,
      attestations: {
        "https://merchant.example": RUST_FIXTURE_DOC,
      },
      requiredIssuer: "https://tinlab.dev",
      requiredConformanceIds: ["x402.v2.price-spike-1000x"],
      nowUnixSecs: NOW_SECS,
    });
    const safeFetch = passingGate.wrapFetch(upstreamFetch);
    const okRes = await safeFetch("https://merchant.example/mcp");
    expect(okRes.status).toBe(200);
    expect(upstreamFetch).toHaveBeenCalledTimes(1);

    // 2. Missing/invalid attestation blocks with 0 upstream calls
    upstreamFetch.mockClear();
    const blockingGate = createTrustGate({
      jwks: RUST_FIXTURE_JWKS,
      attestations: {
        "https://merchant.example": RUST_FIXTURE_DOC,
      },
      nowUnixSecs: NOW_SECS,
    });
    const blockingFetch = blockingGate.wrapFetch(upstreamFetch);
    await expect(blockingFetch("https://untrusted.example/pay")).rejects.toThrow(TrustGateError);
    expect(upstreamFetch).toHaveBeenCalledTimes(0);

    // 2b. Embedded URL credentials must be rejected with 0 upstream calls and redacted
    let credError: unknown;
    try {
      await blockingFetch("https://alice:supersecretpass@merchant.example/mcp");
    } catch (err) {
      credError = err;
    }
    expect(credError).toBeInstanceOf(TrustGateError);
    expect((credError as Error).message).not.toContain("supersecretpass");
    expect(upstreamFetch).toHaveBeenCalledTimes(0);

    // 3. audit_only mode invokes onAuditWarn and forwards upstream request
    const auditEvents: string[] = [];
    const auditGate = createTrustGate({
      jwks: RUST_FIXTURE_JWKS,
      attestations: {},
      mode: "audit_only",
      nowUnixSecs: NOW_SECS,
      onAuditWarn: (ev) => {
        auditEvents.push(`${ev.origin}:${ev.error.code}`);
      },
    });
    const auditFetch = auditGate.wrapFetch(upstreamFetch);
    const auditRes = await auditFetch("https://untrusted.example/pay");
    expect(auditRes.status).toBe(200);
    expect(upstreamFetch).toHaveBeenCalledTimes(1);
    expect(auditEvents).toEqual(["https://untrusted.example:INVALID_SIGNATURE"]);
  });

  it("supports jwksUrl and well-known discovery over HTTPS or loopback HTTP when allowInsecureHttp is enabled", async () => {
    const discoveryFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "http://127.0.0.1:8787/.well-known/jwks.json") {
        return new Response(RUST_FIXTURE_JWKS, { status: 200 });
      }
      if (url === "https://merchant.example/.well-known/tinlab-attestation.json") {
        return new Response(RUST_FIXTURE_DOC, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    // Reject loopback HTTP JWKS when allowInsecureHttp is false (default)
    const strictHttpGate = createTrustGate({
      jwksUrl: "http://127.0.0.1:8787/.well-known/jwks.json",
      discoveryFetch,
      nowUnixSecs: NOW_SECS,
    });
    const strictResult = await strictHttpGate.verifyOrigin("https://merchant.example");
    expect(strictResult.valid).toBe(false);
    expect(discoveryFetch).toHaveBeenCalledTimes(0);

    // Allow loopback HTTP JWKS when allowInsecureHttp: true, still reject non-loopback HTTP target
    const loopbackGate = createTrustGate({
      jwksUrl: "http://127.0.0.1:8787/.well-known/jwks.json",
      allowInsecureHttp: true,
      discoveryFetch,
      nowUnixSecs: NOW_SECS,
    });
    const okResult = await loopbackGate.verifyOrigin("https://merchant.example");
    expect(okResult.valid).toBe(true);
    expect(discoveryFetch).toHaveBeenCalledTimes(2);

    const upstreamFetch = vi.fn(async () => new Response("ok"));
    const wrapped = loopbackGate.wrapFetch(upstreamFetch);
    await expect(wrapped("http://merchant.example/mcp")).rejects.toThrow(TrustGateError);
    expect(upstreamFetch).toHaveBeenCalledTimes(0);
  });

  it("hardens against deep JCS, non-finite clock, crit/b64 JWS, O(n) redaction, redirect SSRF, and audit_only SSRF bypass", async () => {
    // 1. Deep JCS recursion rejected cleanly
    let nested: unknown = "leaf";
    for (let i = 0; i < 80; i += 1) {
      nested = { child: nested };
    }
    expect(() => canonicalizeJcs(nested)).toThrow(JcsError);

    // 2. Non-finite / negative nowUnixSecs rejected
    const badClockRes = await verifyAttestation(RUST_FIXTURE_DOC, RUST_FIXTURE_JWKS, {
      nowUnixSecs: Number.NaN,
    });
    expect(badClockRes.valid).toBe(false);
    expect(badClockRes.errors.some((e) => e.includes("nowUnixSecs"))).toBe(true);

    // 3. crit & b64:false headers rejected fail-closed
    const { privateKey, jwk } = await generateEphemeralKey("k-crit");
    const critDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k-crit", crit: ["exp"] },
      makeSamplePayload(),
    );
    const critRes = await verifyAttestation(critDoc, { keys: [jwk] }, { nowUnixSecs: NOW_SECS });
    expect(critRes.valid).toBe(false);
    expect(critRes.errors.some((e) => e.includes("crit"))).toBe(true);

    const b64FalseDoc = await signAttestation(
      privateKey,
      { alg: "EdDSA", typ: ATTESTATION_JWS_TYP, kid: "k-crit", b64: false },
      makeSamplePayload(),
    );
    const b64Res = await verifyAttestation(b64FalseDoc, { keys: [jwk] }, { nowUnixSecs: NOW_SECS });
    expect(b64Res.valid).toBe(false);
    expect(b64Res.errors.some((e) => e.includes("b64"))).toBe(true);

    // 4. wrapFetch forces redirect: "error" and audit_only still blocks private/metadata SSRF
    const captureFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.redirect).toBe("error");
      return new Response("ok", { status: 200 });
    });
    const passingGate = createTrustGate({
      jwks: RUST_FIXTURE_JWKS,
      attestations: { "https://merchant.example": RUST_FIXTURE_DOC },
      nowUnixSecs: NOW_SECS,
    });
    await passingGate.wrapFetch(captureFetch)("https://merchant.example/api", { redirect: "follow" });
    expect(captureFetch).toHaveBeenCalledTimes(1);

    const auditGate = createTrustGate({
      jwks: RUST_FIXTURE_JWKS,
      attestations: {},
      mode: "audit_only",
      nowUnixSecs: NOW_SECS,
    });
    const auditWrapped = auditGate.wrapFetch(captureFetch);
    await expect(auditWrapped("https://169.254.169.254/latest/meta-data/")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://127.0.0.1/admin")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://127.1/admin")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://0177.0.0.1/admin")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://[64:ff9b::127.0.0.1]/mcp")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://[64:ff9b:1::1]/mcp")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://192.0.0.1/mcp")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://192.88.99.1/mcp")).rejects.toThrow(TrustGateError);
    await expect(auditWrapped("https://alice:secret@merchant.example/mcp")).rejects.toThrow(TrustGateError);
    expect(captureFetch).toHaveBeenCalledTimes(1);

    const scrubbed = redactText(
      "X-TinLab-Admin-Token: adm_secret\nX-TinLab-Internal-Secret: int_secret\nX-TinLab-Attest-Secret: att_secret\ntl_live_0123456789abcdef tl_test_fedcba9876543210 whsec_webhooksecret1234",
    );
    expect(scrubbed).not.toContain("adm_secret");
    expect(scrubbed).not.toContain("int_secret");
    expect(scrubbed).not.toContain("att_secret");
    expect(scrubbed).not.toContain("tl_live_0123456789abcdef");
    expect(scrubbed).not.toContain("tl_test_fedcba9876543210");
    expect(scrubbed).not.toContain("whsec_webhooksecret1234");
  });

  it("maintains redaction parity with tinlab-core for cross-suite headers, JSON keys, query params, and TinSuite tokens", () => {
    const raw = [
      "X-TinTrace-Key: trace_hdr_val",
      "X-TinPlate-Key: plate_hdr_val",
      "X-TinSuite-Key: suite_hdr_val",
      "X-Payment: xpay_hdr_val",
      "X-Auth-Token: auth_hdr_val",
      "X-Access-Token: acc_hdr_val",
      "Api-Key: apikey_hdr_val",
      "X-Amz-Security-Token: amz_hdr_val",
      '{"client_secret":"cs_val","access_token":"at_val","refresh_token":"rt_val","private_key":"pk_val","password":"pw_val","d":"jwk_d_val","ok":"keep"}',
      "https://api.example/mcp?api_key=q_ak&apikey=q_ak2&token=q_tok&access_token=q_at&refresh_token=q_rt&secret=q_sec&password=q_pw&auth=q_auth&safe=ok",
      "tokens ts_live_abcd1234 ts_test_efgh5678 tp_live_ijkl9012 TINTRACE_CANARY_gate_01",
    ].join("\n");

    const scrubbed = redactText(raw);
    for (const secret of [
      "trace_hdr_val",
      "plate_hdr_val",
      "suite_hdr_val",
      "xpay_hdr_val",
      "auth_hdr_val",
      "acc_hdr_val",
      "apikey_hdr_val",
      "amz_hdr_val",
      "cs_val",
      "at_val",
      "rt_val",
      "pk_val",
      "pw_val",
      "jwk_d_val",
      "q_ak",
      "q_ak2",
      "q_tok",
      "q_at",
      "q_rt",
      "q_sec",
      "q_pw",
      "q_auth",
      "ts_live_abcd1234",
      "ts_test_efgh5678",
      "tp_live_ijkl9012",
      "TINTRACE_CANARY_gate_01",
    ]) {
      expect(scrubbed).not.toContain(secret);
    }
    expect(scrubbed).toContain('"ok":"keep"');
    expect(scrubbed).toContain("&safe=ok");
    expect(scrubbed).toContain("[REDACTED_CANARY]");
    expect(redactText(scrubbed)).toBe(scrubbed);
  });
});
