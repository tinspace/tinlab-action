"""Official Python SDK for TinLab (tinlab.dev)."""

from __future__ import annotations

import tinlab_trust_gate as trust_gate
from tinlab_trust_gate import (
    AttestationPayload,
    AttestationTestResult,
    AttestationVerificationResult,
    TrustGate,
    TrustGateError,
    canonicalize_jcs,
    redact_text,
    sha256_jcs_prefixed,
    verify_attestation,
    verify_ed25519,
    wrap_mcp_client,
    wrap_tool,
)

from .client import (
    ALLOWED_INSPECT_KINDS,
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT_SECS,
    MAX_RESPONSE_BYTES,
    TinLabApiError,
    TinLabClient,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ALLOWED_INSPECT_KINDS",
    "AttestationPayload",
    "AttestationTestResult",
    "AttestationVerificationResult",
    "DEFAULT_BASE_URL",
    "DEFAULT_TIMEOUT_SECS",
    "MAX_RESPONSE_BYTES",
    "TinLabApiError",
    "TinLabClient",
    "TrustGate",
    "TrustGateError",
    "canonicalize_jcs",
    "redact_text",
    "sha256_jcs_prefixed",
    "trust_gate",
    "verify_attestation",
    "verify_ed25519",
    "wrap_mcp_client",
    "wrap_tool",
]
