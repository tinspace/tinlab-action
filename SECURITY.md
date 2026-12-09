# Security Policy (`tinspace/tinlab`)

Security and zero-liability isolation are foundational invariants across TinLab's Rust core (`tinlab-core`, `tinlab-wasm`, `tinlab-cli`), Cloudflare Workers (`tinlab-web`, `tinlab-sandbox`, `tinlab-probe`, `tinlab-attest`), Trust Gate SDKs (`@tinlab/trust-gate`, `tinlab-trust-gate`), and GitHub Action (`tinspace/tinlab-action`).

For the complete technical security architecture, SSRF/DoH rules, Worker privilege boundaries, and retention policies, see [docs/SECURITY.md](docs/SECURITY.md).

---

## Supported Versions

| Version | Supported | Notes |
| --- | :---: | --- |
| `0.1.x` (`main`) | Yes | Active security hardening, protocol conformance, and Worker patches |
| `< 0.1.0` | No | Pre-release development snapshots |

---

## Reporting a Vulnerability Privately

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Report suspected vulnerabilities privately via **GitHub Security Advisories**:

- **Private Advisory Submission:** [`https://github.com/tinspace/tinlab-action/security/advisories/new`](https://github.com/tinspace/tinlab-action/security/advisories/new)

### What to Include
1. Affected component(s) (`crates/tinlab-core`, `crates/tinlab-cli`, `workers/probe`, `workers/attest`, `workers/sandbox`, `workers/web`, `packages/trust-gate-ts`, `examples/trust-gate-py`, or `action/action.yml`).
2. Step-by-step minimal reproduction (request payload, CLI command, or test fixture).
3. Security impact assessment (e.g., SSRF filter bypass, JWS/JCS verification bypass, CSP bypass, secret redaction miss, or proxy state bypass).

### Response & Triage Expectations
- **Acknowledgement:** Within **48 hours** of private advisory submission.
- **Initial Triage & Severity Assessment:** Within **5 business days**.
- **Remediation & Coordinated Disclosure:** Critical and high-severity issues are patched on `main` and deployed to edge Workers first, followed by a coordinated advisory and `CHANGELOG.md` entry once a fix is live.

---

## In-Scope Security Areas

- **SSRF & Outbound Probe Isolation (`tinlab-probe`, `tinlab-web` webhooks, `tinlab-cli`):** Bypasses of the `https:`-only port `443` enforcement, IPv4/IPv6 CIDR denylist (including IPv4-mapped IPv6, Teredo, CGNAT, and obfuscated IP literals), concurrent dual-resolver DoH pre-resolution, or `redirect: "manual"` hop limits.
- **Cryptographic Attestation & JCS Canonicalization (`tinlab-attest`, `tinlab-core`, Trust Gate SDKs):** Ed25519 JWS verification flaws (`alg`, `typ`, `kid` revocation, `crit`/`b64` rejection, public JWK private `"d"` key material rejection), RFC 8785 JCS canonicalization discrepancies, or `|n| <= 2^53 - 1` numeric boundary bypasses.
- **Worker Privilege Separation & Auth Controls:** Cross-tenant access to monitors or CI runs, `ATTEST_INTERNAL_SECRET` or `SANDBOX_HMAC_SECRET` fail-closed bypasses, D1 SQL injection, or opt-out/delist (`target_optouts`) enforcement bypasses on public reports and badges.
- **Web UI & SVG Badge Hardening (`tinlab-web`):** Content-Security-Policy (`'unsafe-inline'`-free script hash policy) bypasses, stored/reflected XSS in report views or SVG badges, or raw secret leakage in stored reports/cassettes.
- **Local CLI Guard & VCR Proxy (`tinlab-cli`):** Spend-policy cap bypasses, non-atomic `--state-file` ledger persistence, loopback bind guard bypasses, or hop-by-hop header smuggling.

---

## Scope Boundaries, Non-Goals & Architectural Disclosures

1. **Zero Custody & Testnet/Mock-Only Sandbox:** TinLab never holds user funds, private keys, or live wallets. Mainnet CAIP-2 networks (`eip155:8453`, `eip155:1`, `eip155:10`, `eip155:42161`, `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, etc.) are hard-blocked at compile time and runtime; only `tinlab:mock` and Base Sepolia (`eip155:84532`) are permitted.
2. **Cloudflare Workers DNS-Rebinding Disclosure ([docs/SECURITY.md §1.5](docs/SECURITY.md)):** `tinlab-probe` performs fail-closed concurrent dual-resolver DoH pre-resolution (`cloudflare-dns.com` + `dns.google`) and rejects any non-public IPv4/IPv6 CIDR before calling `fetch()`, **but** the Cloudflare Workers runtime does not allow pinning resolved socket IPs on subsequent `fetch()` calls. Sub-millisecond `TTL=0` DNS rebinding between DoH pre-flight and socket connect is mitigated by strict Worker privilege isolation (`tinlab-probe` has `workers_dev = false`, zero D1/KV/R2 storage bindings, and zero secret bindings, so no platform state or credentials exist inside the probe isolate to exfiltrate).
3. **Intentional Fault Simulation in `tinlab-sandbox`:** The 64 chaos scenarios (`24` x402, `23` MCP, `17` A2A) and 8 Mock Facilitator profiles on `sandbox.tinlab.dev` intentionally return malformed challenges, price spikes, simulated prompt-injection payloads, and protocol faults to test client resilience. These deterministic test responses are expected product behavior, not vulnerabilities, provided they remain confined to stateless sandbox responses.
