# tinlab

Official Python SDK for [TinLab](https://tinlab.dev): a pure-stdlib HTTP client (`TinLabClient`) paired with the [`tinlab-trust-gate`](https://pypi.org/project/tinlab-trust-gate/) Ed25519 + RFC 8785 JCS attestation verifier and fail-closed Trust Gate.

> **Note on the `tinlab` CLI:** The full `tinlab` CLI (`tinlab check`, `ready`, `attack`, `verify`, `reconcile`, `lint-mcp`, `guard`) is a static Rust binary distributed on [GitHub Releases](https://github.com/tinspace/tinlab-action/releases). This Python package intentionally registers **no** console script / `entry_points` so `pip install tinlab` never shadows the native Rust `tinlab` binary on your `PATH`.

## Installation

```bash
pip install tinlab
```

Requires Python 3.10+. Runtime HTTP uses only the Python standard library (`urllib`), and `tinlab-trust-gate>=0.1.0` is installed automatically.

## Quickstart

### HTTP Client (`TinLabClient`)

```python
from tinlab import TinLabClient

client = TinLabClient()  # defaults to https://tinlab.dev

# Service health, scenarios, and public ratings
health = client.health()
scenarios = client.list_scenarios()
ratings = client.get_ratings()

# Fetch JWKS and verify a remote attestation offline
jwks = client.get_jwks()
verification = client.verify_remote_attestation(
    "att_12345",
    expected_origin="https://agent.example.com",
)
print(verification.valid, verification.attestation_id)

# Run a readiness audit or protocol inspection (auto | x402 | mcp | a2a)
audit = client.inspect_readiness("https://agent.example.com")
inspection = client.inspect("https://agent.example.com/mcp", kind="mcp")
```

### Trust Gate (`TrustGate`)

`tinlab` re-exports `TrustGate` and the core `tinlab_trust_gate` APIs directly:

```python
from tinlab import TrustGate, verify_attestation, wrap_tool

gate = TrustGate(
    jwks=jwks,
    expected_origin="https://agent.example.com",
    required_conformance_ids=("x402.v2.payment-required",),
)
```

For full Trust Gate documentation, see `examples/trust-gate-py/README.md` or the [TinLab public repository](https://github.com/tinspace/tinlab-action).
