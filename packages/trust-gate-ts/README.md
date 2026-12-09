# `@tinspace/tinlab-trust-gate`

Zero-dependency TypeScript/WebCrypto SDK for offline verification of TinLab Ed25519 + RFC 8785 JCS attestations and fail-closed agent `fetch` gating.

## Features

- **Zero runtime dependencies**: uses WebCrypto (`crypto.subtle` Ed25519) + pure TypeScript RFC 8785 JCS canonicalization.
- **All 3 JWS attestation formats**: `tinlab-jws-v1` envelope, compact JWS (`header.payload.sig`), and RFC 7515 JWS JSON (`signatures[]` / flattened).
- **Fail-closed verification**: rejects `alg: "none"`, non-`EdDSA` algorithms, missing/mismatched `typ: "tinlab-attestation+jwt"`, private `d` key fields in JWKS, revoked `kid`s, non-canonical `payloadB64`, expired or future timestamps, `failedCount > 0`, origin/issuer mismatches, and missing `conformanceId`s.
- **Secret redaction**: scrubs `sk-...`, `sk_...`, `Bearer ...`, JWTs, `TINLAB_CANARY_*`, PEM keys, sensitive HTTP headers, and URL credentials from details and errors.

## Installation

```bash
npm install @tinspace/tinlab-trust-gate
```

## Usage

```ts
import { createTrustGate, verifyAttestation } from "@tinspace/tinlab-trust-gate";

// 1. Offline single-document verification
const result = await verifyAttestation(attestationJson, jwksJson, {
  expectedOrigin: "https://merchant.example",
  expectedIssuer: "https://tinlab.dev",
  requiredConformanceIds: ["x402.v2.price-spike-1000x"],
});
if (!result.valid) {
  throw new Error(`Untrusted attestation: ${result.errors.join("; ")}`);
}

// 2. Fail-closed fetch wrapper (zero upstream calls if verification fails)
const gate = createTrustGate({
  jwks: jwksJson,
  attestations: { "https://merchant.example": attestationJson },
  requiredConformanceIds: ["x402.v2.price-spike-1000x"],
  mode: "fail_closed",
});

const safeFetch = gate.wrapFetch(fetch);
const res = await safeFetch("https://merchant.example/mcp");
```

## Framework & MCP Client Adapters (`@tinspace/tinlab-trust-gate/adapters`)

Zero-dependency duck-typed adapters verify TinLab origin attestations fail-closed before tool execution or MCP transport dispatch (zero third-party peer dependencies required):

```ts
import {
  createLangChainToolGate,
  createMcpClientTransportGate,
  createOpenAiAgentsToolGate,
  createTrustGate,
  createVercelAiToolGate,
} from "@tinspace/tinlab-trust-gate/adapters";

const gate = createTrustGate({ jwks: jwksJson, attestations });

const safeLangChainTool = createLangChainToolGate(langChainTool, {
  gate,
  origin: "https://merchant.example",
});
const safeOpenAiTool = createOpenAiAgentsToolGate(openAiTool, {
  gate,
  origin: "https://merchant.example",
});
const safeVercelTool = createVercelAiToolGate(vercelTool, {
  gate,
  origin: "https://merchant.example",
});
const safeMcpTransport = createMcpClientTransportGate(mcpTransport, {
  gate,
  origin: "https://merchant.example",
});
```

`createMcpClientTransportGate` gates `tools/call`, `resources/read`, and `prompts/get` across `send(message)` and `fetch` before outbound execution.

## Security & Provenance

- **Verify-only SDK:** `@tinspace/tinlab-trust-gate` performs strictly public-key verification using runtime WebCrypto (`crypto.subtle` Ed25519) and rejects any JWK containing private key material (`d`). It never holds private keys or signs attestations.
- **RFC 8785 JCS Safe-Integer Policy:** Numbers outside `|n| <= 2^53 - 1` (`9007199254740991`) are rejected fail-closed to ensure cross-language canonicalization parity with Rust `tinlab-core` and Python `tinlab-trust-gate`.
- **SLSA & npm Provenance:** Releases are built and published from [`.github/workflows/publish-sdks.yml`](../../.github/workflows/publish-sdks.yml) with `npm publish --provenance --access public` and GitHub Actions build-provenance attestations (`actions/attest-build-provenance`).
