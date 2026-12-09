"""Pure-stdlib Python 3.10+ SDK for TinLab Ed25519 + RFC 8785 JCS attestation verification."""

from .adapters import DEFAULT_GATED_MCP_METHODS, wrap_mcp_client, wrap_tool
from .ed25519 import is_valid_ed25519_public_key, verify_ed25519
from .gate import TrustGate, TrustGateError
from .jcs import JcsError, MAX_JCS_SAFE_INTEGER, canonicalize_jcs, sha256_jcs_prefixed
from .redact import SENSITIVE_HEADERS, contains_secret_or_canary, redact_text
from .verify import (
    ATTESTATION_JWS_FORMAT,
    ATTESTATION_JWS_TYP,
    ATTESTATION_SCHEMA_VERSION,
    DEFAULT_ATTESTATION_ISSUER,
    MAX_ATTESTATION_BYTES,
    MAX_JWKS_BYTES,
    AttestationPayload,
    AttestationTestResult,
    AttestationVerificationResult,
    decode_base64url,
    is_valid_https_origin,
    parse_iso8601_unix_secs,
    verify_attestation,
)

__all__ = [
    "ATTESTATION_JWS_FORMAT",
    "ATTESTATION_JWS_TYP",
    "ATTESTATION_SCHEMA_VERSION",
    "DEFAULT_ATTESTATION_ISSUER",
    "DEFAULT_GATED_MCP_METHODS",
    "MAX_ATTESTATION_BYTES",
    "MAX_JCS_SAFE_INTEGER",
    "MAX_JWKS_BYTES",
    "SENSITIVE_HEADERS",
    "AttestationPayload",
    "AttestationTestResult",
    "AttestationVerificationResult",
    "JcsError",
    "TrustGate",
    "TrustGateError",
    "canonicalize_jcs",
    "contains_secret_or_canary",
    "decode_base64url",
    "is_valid_ed25519_public_key",
    "is_valid_https_origin",
    "parse_iso8601_unix_secs",
    "redact_text",
    "sha256_jcs_prefixed",
    "verify_attestation",
    "verify_ed25519",
    "wrap_mcp_client",
    "wrap_tool",
]
