# `tinlab-trust-gate` (Pure-Stdlib Python 3.10+)

Zero-dependency Python Trust Gate & offline Ed25519 + RFC 8785 JCS attestation verifier. Uses only Python standard library modules (`hashlib`, `json`, `base64`, `urllib.request`, `datetime`, `re`).

## Features

- **Pure-stdlib RFC 8032 Ed25519 verification**: strict canonical `y < p` and `0 <= S < L` checks plus small-order point rejection with zero third-party packages (`cryptography` / `pynacl` not required).
- **Pure-stdlib RFC 8785 JCS canonicalization**: UTF-16 code unit key ordering and ECMA-262 number formatting matching `tinlab-core` and `@tinlab/trust-gate`.
- **Fail-closed verification & `TrustGate`**: blocks untrusted origins with zero outbound transport calls by default, with optional `audit_only` callback mode.

## Quickstart

```python
from tinlab_trust_gate import TrustGate, verify_attestation

result = verify_attestation(
    attestation_json,
    jwks_json,
    expected_origin="https://merchant.example",
    required_conformance_ids=["x402.v2.price-spike-1000x"],
)
assert result.valid

gate = TrustGate(
    jwks=jwks_json,
    attestations={"https://merchant.example": attestation_json},
    required_conformance_ids=["x402.v2.price-spike-1000x"],
)
status, headers, body = gate.call_url("https://merchant.example/mcp")
```

## Tool & MCP Client Adapters

Use zero-dependency duck-typed helpers to guard any Python callable, tool object (`invoke`/`run`/`execute`), or MCP client (`send`/`request`/`call_tool`/`read_resource`/`get_prompt`):

```python
from tinlab_trust_gate import TrustGate, wrap_mcp_client, wrap_tool

safe_tool = wrap_tool(gate, my_tool, origin="https://merchant.example")
safe_mcp = wrap_mcp_client(gate, mcp_client, origin="https://merchant.example")
```

## Security Note — Verify-Only (Do Not Use for Signing)

> **Warning:** `tinlab_trust_gate/ed25519.py` is a **verify-only**, pure-Python Ed25519 implementation built on standard Python big-integer and branching arithmetic, which is **variable-time**.
>
> - **Safe for attestation verification:** All inputs to `verify_attestation` and `TrustGate` (public keys from `/.well-known/jwks.json`, attestation payloads, and signatures) are public values, so variable-time verification does not expose secret material.
> - **DO NOT adapt for private-key signing:** You **MUST NOT** reuse or extend `ed25519.py` for private-key signing, key generation, or any scalar multiplication involving secret keys — variable-time arithmetic leaks private key bits via timing side channels. Use a constant-time cryptographic implementation (such as Rust `ed25519-dalek`, WebCrypto `Ed25519`, or libsodium / `cryptography`) for signing.
> - **Private key rejection:** `verify_attestation` fails closed if any JWK in a JWKS contains a private `"d"` field.

## Running Tests

```powershell
python -m unittest discover -s examples/trust-gate-py/tests -v
```

## Release & Provenance

Distributions (`sdist` and `wheel`) are built, checked with `twine check`, attested with `actions/attest-build-provenance`, and published to PyPI via OIDC Trusted Publishing from [`.github/workflows/publish-sdks.yml`](../../.github/workflows/publish-sdks.yml).
