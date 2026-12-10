![TinLab: 64-scenario agent chaos sandbox and trust gate](https://github.com/tinspace/tinlab-action/raw/main/docs/media/tinlab-hero.svg)

# TinLab — 64-Scenario Agent Chaos Sandbox, Trust Gate & Action (`tinspace/tinlab-action`)

[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-TinLab_Action-2ea44f?logo=github)](https://github.com/marketplace/actions/tinlab-chaos-readiness-gate)
[![GitHub Release](https://img.shields.io/github/v/release/tinspace/tinlab-action?label=Rust%20CLI&color=22d3ee)](https://github.com/tinspace/tinlab-action/releases/tag/v0.1.0)
[![npm @tinspace/tinlab-trust-gate](https://img.shields.io/npm/v/%40tinspace%2Ftinlab-trust-gate?label=npm%20%40tinspace%2Ftinlab-trust-gate&color=22d3ee)](https://www.npmjs.com/package/@tinspace/tinlab-trust-gate)
[![PyPI tinlab](https://img.shields.io/pypi/v/tinlab?label=PyPI%20tinlab&color=0ea5e9)](https://pypi.org/project/tinlab/)
[![PyPI tinlab-trust-gate](https://img.shields.io/pypi/v/tinlab-trust-gate?label=PyPI%20tinlab-trust-gate&color=0ea5e9)](https://pypi.org/project/tinlab-trust-gate/)
[![TinLab 100/100 Agent Ready](https://img.shields.io/badge/TinLab_Readiness-100%2F100_Agent_Ready-22c55e)](https://tinlab.dev/ratings)
[![Tin Suite Hub](https://img.shields.io/badge/Tin_Suite-tinspace.dev-111827)](https://tinspace.dev)

> **Deterministic crash-test lab for x402 v2, MCP, and A2A v1.0 agents — neutral `0–100` Readiness Scores and offline-verifiable Ed25519 JWS + RFC 8785 JCS attestations.**
> [Workbench (tinlab.dev)](https://tinlab.dev) · [Chaos Sandbox](https://sandbox.tinlab.dev) · [Live Ratings (100/100)](https://tinlab.dev/ratings) · [Rust CLI v0.1.0](https://github.com/tinspace/tinlab-action/releases/tag/v0.1.0) · [npm Trust Gate](https://www.npmjs.com/package/@tinspace/tinlab-trust-gate) · [PyPI SDK](https://pypi.org/project/tinlab/)

Official public GitHub repository for the **TinLab GitHub Action** (`tinspace/tinlab-action`), prebuilt static `tinlab` CLI release binaries, and Trust Gate SDKs:

- **GitHub Action (`tinspace/tinlab-action`):** Run deterministic **x402 v2**, **MCP (`2025-03-26` / `2025-11-25` / `2026-07-28`)**, and **A2A v1.0** chaos suites (`mode: test`), unified protocol checks (`mode: check`), and 0-100 Agent Readiness audits (`mode: ready`) in CI using a **SHA-256-verified** static `tinlab` binary.
- **TypeScript SDK (`@tinspace/tinlab-trust-gate`):** Zero-dependency WebCrypto Ed25519 + RFC 8785 JCS attestation verifier and fail-closed `fetch` / MCP / tool adapters ([packages/trust-gate-ts](packages/trust-gate-ts/README.md)).
- **Python Trust Gate SDK (`tinlab-trust-gate`):** Pure-stdlib Python 3.10+ Ed25519 + RFC 8785 JCS attestation verifier ([examples/trust-gate-py](examples/trust-gate-py/README.md)).
- **Python Client SDK (`tinlab`):** Pure-stdlib `TinLabClient` + re-exported `TrustGate` ([packages/tinlab-py](packages/tinlab-py/README.md)).

| Chaos Scenarios | Mock Facilitators | Attestations | Mainnet Guard | Platforms |
| --- | --- | --- | --- | --- |
| `64` deterministic (`24` x402 + `23` MCP + `17` A2A) | `8` profiles (`expired`, `double-spend`, etc.) | Offline Ed25519 JWS + RFC 8785 JCS | Rejects mainnet x402 (`tinlab:mock` & Base Sepolia only) | `5` CLI targets + CycloneDX SBOM |

---

## 1. 30-Second Zero-Signup Browser Workbench Quickstart

1. Open [tinlab.dev](https://tinlab.dev) (no signup required).
2. Run the **Starter-8** or full **64-scenario** deterministic chaos suite against [sandbox.tinlab.dev](https://sandbox.tinlab.dev).
3. Grade any live agent endpoint or MCP server (`0–100` Readiness Score + OWASP MCP Top 10 & token-budget checks) and inspect signed Ed25519 attestations at [tinlab.dev/ratings](https://tinlab.dev/ratings).

---

## 2. Deterministic Chaos & Mock Facilitator Coverage

| Protocol / Surface | Scenario Count | What TinLab Stress-Tests |
| --- | --- | --- |
| **x402 v2 (Mock & Base Sepolia `eip155:84532`)** | `24` scenarios | `8` mock facilitator profiles (`insufficient-funds`, `expired`, `wrong-recipient`, `slow-settle`, `double-spend`, `upto-overcap`, `mainnet-reject`, happy path) |
| **MCP (`2025-03-26`, `2025-11-25`, `2026-07-28`)** | `23` scenarios | Tool poisoning, rug-pull schema mutations, `4,000`-token budget bloat, `outputSchema` checks, Streamable HTTP negotiation |
| **A2A v1.0** | `17` scenarios | Agent Card HTTPS/auth hygiene, SSRF callback redirects, delegation hijacks, Ed25519 card signatures |

---

## 3. Rust CLI & Trust Gate SDKs

![TinLab CLI & Chaos Sandbox Demo](https://github.com/tinspace/tinlab-action/raw/main/docs/media/tinlab-cli-chaos.gif)

### Install CLI & Trust Gate SDKs
```bash
# Prebuilt 5-platform Rust CLI binaries + CycloneDX SBOM + SHA256SUMS.txt:
# https://github.com/tinspace/tinlab-action/releases/tag/v0.1.0

# TypeScript / Python Trust Gate SDKs (offline Ed25519 JWS + RFC 8785 JCS verification)
npm install @tinspace/tinlab-trust-gate
pip install tinlab-trust-gate tinlab
```

### CLI Workflow
```bash
# 1. Run deterministic chaos scenarios against sandbox.tinlab.dev
tinlab test --target https://sandbox.tinlab.dev --suite starter-8

# 2. Check live MCP endpoint readiness & 4,000-token schema budget
tinlab check https://api.tinplate.dev/mcp --max-tokens 4000

# 3. Generate & offline-verify an Ed25519 JWS readiness attestation
tinlab ready https://api.tinplate.dev/mcp --attest
```

---

## 4. GitHub Action Quick Start (SHA-Pinned)

Pin the action to an immutable 40-character commit SHA in your workflow:

```yaml
name: TinLab Chaos Gate

on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  tinlab-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Run TinLab chaos suite
        id: tinlab
        uses: tinspace/tinlab-action@c3c221a6ea046e1a2ca51aa648f6470bd873adc5 # v0.1.0
        with:
          mode: "test"
          suite: ./examples/chaos-suite.yaml
          policy: ./examples/spend-policy.yaml
          version: "0.1.0"
```

### Agent Readiness & Unified Check Modes (`v2`)

```yaml
      - name: Gate deployment on Agent Readiness >= 80
        uses: tinspace/tinlab-action@c3c221a6ea046e1a2ca51aa648f6470bd873adc5 # v0.1.0
        with:
          mode: "ready"
          target: "https://agent.example.com"
          min_score: "80"
          upload_sarif: "true"
          write_step_summary: "true"

      - name: Audit local MCP / Readiness fixture
        uses: tinspace/tinlab-action@c3c221a6ea046e1a2ca51aa648f6470bd873adc5 # v0.1.0
        with:
          mode: "check"
          target: ./examples/readiness-fixture.json
          min_score: "75"
```

### Inputs

| Input | Required | Default | Description |
| --- | :---: | --- | --- |
| `suite` | Conditional | `""` | Path to the declarative `version: 1` TinLab Chaos Suite YAML file (required when `mode: "test"`; optional fallback target for `check`/`ready`). |
| `mode` | No | `"test"` | Execution mode: `"test"` (`tinlab test`), `"check"` (`tinlab check`), or `"ready"` (`tinlab ready`). |
| `min_score` | No | `""` | Optional integer `0`-`100`; passes `--min-score` when non-empty in `"check"` or `"ready"` mode (exits `2` below threshold). |
| `target` | No | `""` | Target URL or local JSON file in `"check"`/`"ready"` modes, or target base URL override in `"test"` mode. |
| `policy` | No | `""` | Override path to `spend-policy.yaml` (`mode: "test"`). |
| `cassette` | No | `""` | Path to recorded JSONL VCR cassette for offline replay (`tinlab test --cassette`). |
| `version` | No | `"0.1.0"` | TinLab CLI release version to download (`0.1.0` or `v0.1.0`). |
| `repository` | No | `"tinspace/tinlab-action"` | GitHub `<owner>/<repo>` hosting release archives and `SHA256SUMS.txt`. |
| `binary_path` | No | `""` | Pre-installed or locally built `tinlab` binary path (skips release download). |
| `checksum_sha256` | No | `""` | Optional 64-char hex SHA-256 override; if empty on release download, verifies against `SHA256SUMS.txt`. |
| `verify_provenance` | No | `"false"` | Verify GitHub SLSA build provenance attestation via `gh attestation verify` (`"auto"`, `"true"`, or `"false"`). |
| `sarif_out` | No | `"tinlab-results.sarif"` | Output file path for SARIF v2.1.0 results. |
| `markdown_out` | No | `"tinlab-summary.md"` | Output file path for Markdown PR summary. |
| `json_out` | No | `"tinlab-report.json"` | Output file path for JSON report. |
| `upload_sarif` | No | `"false"` | Upload generated SARIF file via pinned `github/codeql-action/upload-sarif`. |
| `write_step_summary` | No | `"true"` | Append `markdown_out` to `$GITHUB_STEP_SUMMARY`. |
| `print_response` | No | `"false"` | Print full JSON report to stdout (`--format json`) instead of concise summary. |
| `timeout_ms` | No | `"10000"` | Request and command timeout in milliseconds. |
| `tinlab_api_key` | No | `""` | Optional TinLab API key for uploading CI run results to `/api/ci-runs`. |
| `tinlab_api_url` | No | `"https://tinlab.dev"` | Hosted TinLab API origin URL (`https://`). |
| `comment_on_pr` | No | `"false"` | Post or update a sticky idempotent TinLab PR comment. |
| `github_token` | No | `${{ github.token }}` | GitHub token used when `comment_on_pr` is `"true"`. |
| `baseline_json` | No | `""` | Optional path to a baseline TinLab JSON report for computing score/token deltas in PR comments. |

---

## 5. Neutrality Firewall, Security, License & Service Policy

- **Neutrality Firewall:** TinLab's public `0–100` Readiness Scores are strictly deterministic and isolated. Optional self-hosted `tinlab guard` runtime tooling is excluded from public scoring.
- **No Mainnet Acceptance:** `sandbox.tinlab.dev` strictly rejects mainnet `x402` payments (`tinlab:mock` and Base Sepolia `eip155:84532` only).
- **Support & Security:** Visit [tinlab.dev](https://tinlab.dev) · [Security Center](https://tinlab.dev/security) · [GDPR](https://tinlab.dev/security/gdpr) · [Privacy](https://tinlab.dev/privacy) or email [support@tinspace.dev](mailto:support@tinspace.dev) / [security@tinspace.dev](mailto:security@tinspace.dev). For private vulnerability reporting, see [SECURITY.md](SECURITY.md).
- **License:** Licensed under the [MIT License](LICENSE-MIT).
- **Service Policy:** Self-serve TinLab APIs, sandbox, CLI, and SDKs are provided **as-is, best-effort, no SLA unless agreed in a written Business/Enterprise contract.**
- **Sibling Suite:** [Tinplate](https://tinplate.dev) · [TinTrace](https://tintrace.dev) · [Tinspace](https://tinspace.dev)
