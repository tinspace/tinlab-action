"""Offline verification of TinLab Ed25519 + RFC 8785 JCS attestations."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import re
import time
from typing import Any, Sequence
from urllib.parse import urlsplit

from .ed25519 import verify_ed25519
from .jcs import JcsError, canonicalize_jcs
from .redact import contains_secret_or_canary, redact_text

ATTESTATION_SCHEMA_VERSION = "tinlab.attestation/v1"
ATTESTATION_JWS_FORMAT = "tinlab-jws-v1"
ATTESTATION_JWS_TYP = "tinlab-attestation+jwt"
DEFAULT_ATTESTATION_ISSUER = "https://tinlab.dev"
MAX_ATTESTATION_BYTES = 1024 * 1024
MAX_JWKS_BYTES = 256 * 1024
MAX_JWS_SIGNATURES = 16

_ATTESTATION_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_BASE64URL_CHARS_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_UNPAD_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ISO_8601_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|z|([+-])(\d{2}):(\d{2}))$"
)


@dataclass(frozen=True)
class AttestationTestResult:
    conformance_id: str
    scenario_id: str
    spec_version: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class AttestationPayload:
    schema_version: str
    attestation_id: str
    subject_origin: str
    suite_version: str
    spec_versions: list[str]
    issued_at: str
    expires_at: str
    passed_count: int
    failed_count: int
    results: list[AttestationTestResult]
    issuer: str
    manifest_sha256: str | None = None


@dataclass
class AttestationVerificationResult:
    valid: bool
    signature_valid: bool
    format: str = "unknown"
    key_id: str | None = None
    alg: str | None = None
    typ: str | None = None
    key_revoked: bool = False
    expired: bool = False
    not_yet_valid: bool = False
    schema_version: str | None = None
    attestation_id: str | None = None
    subject_origin: str | None = None
    issuer: str | None = None
    suite_version: str | None = None
    manifest_sha256: str | None = None
    issued_at: str | None = None
    expires_at: str | None = None
    passed_count: int | None = None
    failed_count: int | None = None
    payload: AttestationPayload | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _SignatureCandidate:
    protected_b64: str
    signature_b64: str


@dataclass(frozen=True)
class _ParsedDocument:
    format: str
    payload_b64: str
    inline_payload_val: dict[str, Any] | None
    signatures: list[_SignatureCandidate]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_leap_year(year: int) -> bool:
    return (year % 4 == 0 and year % 100 != 0) or year % 400 == 0


def _days_in_month(year: int, month: int) -> int:
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    if month == 2:
        return 29 if _is_leap_year(year) else 28
    return 0


def parse_iso8601_unix_secs(timestamp: str) -> int:
    """Parses RFC 3339 / ISO-8601 timestamp into non-negative Unix seconds."""
    s = timestamp.strip()
    if not s.isascii():
        raise ValueError(f"ISO-8601 timestamp '{s}' contains non-ASCII characters")
    m = _ISO_8601_RE.match(s)
    if not m:
        raise ValueError(f"ISO-8601 timestamp '{s}' must use YYYY-MM-DDTHH:MM:SSZ format")

    year = int(m.group(1))
    month = int(m.group(2))
    day = int(m.group(3))
    hour = int(m.group(4))
    minute = int(m.group(5))
    second = int(m.group(6))

    if (
        year < 1970
        or year > 9999
        or month < 1
        or month > 12
        or day < 1
        or day > _days_in_month(year, month)
        or hour > 23
        or minute > 59
        or second > 59
    ):
        raise ValueError(f"ISO-8601 timestamp '{s}' contains out-of-range calendar fields")

    tz_part = m.group(8)
    offset_secs = 0
    if tz_part not in ("Z", "z"):
        sign = -1 if m.group(9) == "-" else 1
        tz_h = int(m.group(10))
        tz_m = int(m.group(11))
        if tz_h > 23 or tz_m > 59:
            raise ValueError(f"ISO-8601 timestamp '{s}' has out-of-range timezone offset '{tz_part}'")
        offset_secs = sign * (tz_h * 3600 + tz_m * 60)

    dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    epoch = int(dt.timestamp()) - offset_secs
    if epoch < 0:
        raise ValueError(f"ISO-8601 timestamp '{s}' precedes Unix epoch")
    return epoch


def decode_base64url(value: str) -> bytes:
    """Strictly decodes RFC 4648 base64url (unpadded or cleanly padded)."""
    trimmed = value.strip()
    if not trimmed or not _BASE64URL_CHARS_RE.match(trimmed):
        raise ValueError("invalid base64url characters")
    if "=" in trimmed and len(trimmed) % 4 != 0:
        raise ValueError("invalid base64url padding length")
    unpadded = trimmed.rstrip("=")
    if "=" in unpadded or len(unpadded) % 4 == 1:
        raise ValueError("malformed base64url segment")
    pad_len = (4 - (len(unpadded) % 4)) % 4
    return base64.urlsafe_b64decode(unpadded + ("=" * pad_len))


def is_valid_https_origin(origin: str) -> bool:
    """Checks that ``origin`` is a bare ``https://host[:port]`` without path/query/userinfo."""
    if not isinstance(origin, str) or not origin.startswith("https://"):
        return False
    rest = origin[len("https://") :]
    if not rest or any(ch in rest for ch in ("/", "?", "#", "@")) or any(ch.isspace() for ch in rest):
        return False
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
        return False
    if not parsed.hostname or parsed.path or parsed.query or parsed.fragment:
        return False
    expected = f"https://{parsed.netloc}"
    _ = port  # validated above via parsed.port
    return expected == origin


def _normalize_expected_origin(raw: str, label: str) -> str:
    trimmed = raw.strip()
    try:
        parsed = urlsplit(trimmed)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} '{trimmed}' is not a valid URL origin") from exc
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
    ):
        raise ValueError(f"{label} '{trimmed}' must be an https:// origin without credentials")
    host_lower = parsed.hostname.lower()
    host = f"[{host_lower}]" if ":" in host_lower else host_lower
    if port is not None and port != 443:
        return f"https://{host}:{port}"
    return f"https://{host}"


def _required_non_empty_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"missing or empty string field '{field_name}'")
    return val.strip()


def _parse_public_jwks(jwks_input: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(jwks_input, str):
        if len(jwks_input.encode("utf-8")) > MAX_JWKS_BYTES:
            raise ValueError(f"JWKS document exceeds {MAX_JWKS_BYTES} byte limit")
        try:
            raw = json.loads(jwks_input)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JWKS JSON: {exc}") from exc
    elif isinstance(jwks_input, dict):
        serialized = json.dumps(jwks_input, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > MAX_JWKS_BYTES:
            raise ValueError(f"JWKS document exceeds {MAX_JWKS_BYTES} byte limit")
        raw = jwks_input
    else:
        raise ValueError("JWKS document must be a JSON string or dict")

    if not isinstance(raw, dict):
        raise ValueError("JWKS document root must be a JSON object")
    keys = raw.get("keys")
    if not isinstance(keys, list):
        raise ValueError("JWKS document missing 'keys' array")
    if not keys:
        raise ValueError("JWKS 'keys' array is empty")

    validated_keys: list[dict[str, Any]] = []
    for idx, item in enumerate(keys):
        if not isinstance(item, dict):
            raise ValueError(f"JWKS keys[{idx}] must be a JSON object")
        if "d" in item:
            raise ValueError(f"JWKS keys[{idx}] contains forbidden private key material 'd'")
        kty = _required_non_empty_str(item.get("kty"), f"keys[{idx}].kty")
        crv = _required_non_empty_str(item.get("crv"), f"keys[{idx}].crv")
        x = _required_non_empty_str(item.get("x"), f"keys[{idx}].x")
        kid = _required_non_empty_str(item.get("kid"), f"keys[{idx}].kid")
        alg = item.get("alg")
        key_use = item.get("use")
        revoked = item.get("revoked")
        if alg is not None and not isinstance(alg, str):
            raise ValueError(f"JWKS keys[{idx}].alg must be a string")
        if key_use is not None and not isinstance(key_use, str):
            raise ValueError(f"JWKS keys[{idx}].use must be a string")
        if revoked is not None and not isinstance(revoked, bool):
            raise ValueError(f"JWKS keys[{idx}].revoked must be a boolean")
        validated_keys.append(
            {
                "kty": kty,
                "crv": crv,
                "x": x,
                "kid": kid,
                "alg": alg,
                "use": key_use,
                "revoked": revoked,
            }
        )

    revoked_kids = raw.get("revokedKids", [])
    if revoked_kids is None:
        revoked_kids = []
    if not isinstance(revoked_kids, list) or any(not isinstance(k, str) for k in revoked_kids):
        raise ValueError("JWKS 'revokedKids' must be an array of strings")

    return {"keys": validated_keys, "revokedKids": [k.strip() for k in revoked_kids if k.strip()]}


def _parse_compact_jws(trimmed: str) -> _ParsedDocument:
    parts = trimmed.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError("compact JWS attestation must contain exactly 3 non-empty dot-separated segments")
    return _ParsedDocument(
        format="compact-jws",
        payload_b64=parts[1],
        inline_payload_val=None,
        signatures=[_SignatureCandidate(protected_b64=parts[0], signature_b64=parts[2])],
    )


def _parse_tinlab_envelope(obj: dict[str, Any]) -> _ParsedDocument:
    fmt = obj.get("format")
    if fmt is not None and fmt != ATTESTATION_JWS_FORMAT:
        raise ValueError(f"unsupported attestation format (expected '{ATTESTATION_JWS_FORMAT}')")
    protected_b64 = _required_non_empty_str(obj.get("protectedHeaderB64"), "protectedHeaderB64")
    payload_b64 = _required_non_empty_str(obj.get("payloadB64"), "payloadB64")
    signature_b64 = _required_non_empty_str(obj.get("signatureB64"), "signatureB64")
    payload_val = obj.get("payload")
    if not isinstance(payload_val, dict):
        raise ValueError("tinlab-jws-v1 document missing object 'payload'")
    return _ParsedDocument(
        format=ATTESTATION_JWS_FORMAT,
        payload_b64=payload_b64,
        inline_payload_val=payload_val,
        signatures=[_SignatureCandidate(protected_b64=protected_b64, signature_b64=signature_b64)],
    )


def _parse_standard_jws_json(obj: dict[str, Any], payload_str: str) -> _ParsedDocument:
    trimmed_payload = payload_str.strip()
    if not trimmed_payload:
        raise ValueError("JWS JSON 'payload' string is empty")
    sigs_raw = obj.get("signatures")
    if isinstance(sigs_raw, list):
        if not sigs_raw:
            raise ValueError("JWS JSON 'signatures' array is empty")
        if len(sigs_raw) > MAX_JWS_SIGNATURES:
            raise ValueError(f"JWS JSON 'signatures' exceeds maximum of {MAX_JWS_SIGNATURES}")
        candidates: list[_SignatureCandidate] = []
        for idx, item in enumerate(sigs_raw):
            if not isinstance(item, dict):
                raise ValueError(f"signatures[{idx}] must be an object")
            candidates.append(
                _SignatureCandidate(
                    protected_b64=_required_non_empty_str(item.get("protected"), f"signatures[{idx}].protected"),
                    signature_b64=_required_non_empty_str(item.get("signature"), f"signatures[{idx}].signature"),
                )
            )
        return _ParsedDocument(
            format="jws-json",
            payload_b64=trimmed_payload,
            inline_payload_val=None,
            signatures=candidates,
        )

    if "protected" in obj or "signature" in obj:
        return _ParsedDocument(
            format="jws-json-flattened",
            payload_b64=trimmed_payload,
            inline_payload_val=None,
            signatures=[
                _SignatureCandidate(
                    protected_b64=_required_non_empty_str(obj.get("protected"), "protected"),
                    signature_b64=_required_non_empty_str(obj.get("signature"), "signature"),
                )
            ],
        )

    raise ValueError("unrecognized attestation document structure")


def _parse_attestation_object(obj: dict[str, Any]) -> _ParsedDocument:
    if any(k in obj for k in ("protectedHeaderB64", "payloadB64", "signatureB64")):
        return _parse_tinlab_envelope(obj)
    if isinstance(obj.get("payload"), str):
        return _parse_standard_jws_json(obj, obj["payload"])
    if "attestation" in obj and obj["attestation"] is not None:
        inner = obj["attestation"]
        if isinstance(inner, str):
            return _parse_compact_jws(inner.strip())
        if isinstance(inner, dict):
            if any(k in inner for k in ("protectedHeaderB64", "payloadB64", "signatureB64")):
                return _parse_tinlab_envelope(inner)
            if isinstance(inner.get("payload"), str):
                return _parse_standard_jws_json(inner, inner["payload"])
    raise ValueError("unrecognized attestation document structure")


def _parse_attestation_document(doc_or_compact: str | dict[str, Any]) -> _ParsedDocument:
    if isinstance(doc_or_compact, str):
        if len(doc_or_compact.encode("utf-8")) > MAX_ATTESTATION_BYTES:
            raise ValueError(f"attestation document exceeds {MAX_ATTESTATION_BYTES} byte limit")
        trimmed = doc_or_compact.strip()
        if not trimmed:
            raise ValueError("attestation document is empty")
        if not trimmed.startswith("{"):
            return _parse_compact_jws(trimmed)
        try:
            val = json.loads(trimmed)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid attestation JSON document: {exc}") from exc
        if not isinstance(val, dict):
            raise ValueError("attestation JSON root must be an object")
        return _parse_attestation_object(val)

    if isinstance(doc_or_compact, dict):
        serialized = json.dumps(doc_or_compact, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > MAX_ATTESTATION_BYTES:
            raise ValueError(f"attestation document exceeds {MAX_ATTESTATION_BYTES} byte limit")
        return _parse_attestation_object(doc_or_compact)

    raise ValueError("attestation document must be a JSON string, dict, or compact JWS")


def _verify_single_signature(
    candidate: _SignatureCandidate,
    payload_b64: str,
    jwks: dict[str, Any],
    res: AttestationVerificationResult,
) -> str | None:
    if (
        not _UNPAD_BASE64URL_RE.match(candidate.protected_b64)
        or not _UNPAD_BASE64URL_RE.match(payload_b64)
        or not _UNPAD_BASE64URL_RE.match(candidate.signature_b64)
    ):
        return "JWS compact segments must use unpadded base64url characters"
    try:
        header_bytes = decode_base64url(candidate.protected_b64)
    except ValueError:
        return "JWS protected header is not valid base64url"
    try:
        header_val = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return f"JWS protected header is not valid JSON: {exc}"
    if not isinstance(header_val, dict):
        return "JWS protected header must be a JSON object"
    if "crit" in header_val:
        return "JWS protected header 'crit' extensions are not supported"
    if header_val.get("b64") is False:
        return "JWS unencoded payload ('b64': False) is not supported"

    alg = header_val.get("alg")
    typ = header_val.get("typ")
    kid_raw = header_val.get("kid")
    if not isinstance(alg, str):
        return "JWS protected header missing string 'alg'"
    if typ is not None and not isinstance(typ, str):
        return "JWS protected header 'typ' must be a string"
    if kid_raw is not None and not isinstance(kid_raw, str):
        return "JWS protected header 'kid' must be a string"

    res.alg = alg
    res.typ = typ
    res.key_id = kid_raw

    if alg != "EdDSA":
        return f"unsupported JWS alg '{alg}': only 'EdDSA' is permitted"
    if typ is None:
        return f"JWS protected header missing required typ '{ATTESTATION_JWS_TYP}'"
    if typ != ATTESTATION_JWS_TYP:
        return f"unsupported JWS typ '{typ}': expected '{ATTESTATION_JWS_TYP}'"

    kid = kid_raw.strip() if isinstance(kid_raw, str) else ""
    if not kid:
        return "JWS protected header missing required 'kid'"

    if kid in jwks["revokedKids"]:
        res.key_revoked = True
        return f"signing key '{kid}' is listed in JWKS revokedKids"

    jwk = next((k for k in jwks["keys"] if k["kid"] == kid), None)
    if jwk is None:
        return f"unknown signing key kid '{kid}' in JWKS"
    if jwk["revoked"] is True:
        res.key_revoked = True
        return f"signing key '{kid}' is marked revoked in JWKS"

    if jwk["kty"] != "OKP" or jwk["crv"] != "Ed25519":
        return f"unsupported JWK key type '{jwk['kty']}/{jwk['crv']}' for kid '{kid}': expected OKP/Ed25519"
    if jwk["alg"] is not None and jwk["alg"] != "EdDSA":
        return f"JWK alg '{jwk['alg']}' for kid '{kid}' does not allow EdDSA"
    if jwk["use"] is not None and jwk["use"] != "sig":
        return f"JWK use '{jwk['use']}' for kid '{kid}' is not 'sig'"

    try:
        pk_bytes = decode_base64url(jwk["x"])
    except ValueError:
        return f"JWK public key 'x' for kid '{kid}' is invalid base64url"
    if len(pk_bytes) != 32:
        return f"Ed25519 public key 'x' for kid '{kid}' must be 32 bytes, got {len(pk_bytes)}"

    try:
        sig_bytes = decode_base64url(candidate.signature_b64)
    except ValueError:
        return "JWS signature is not valid base64url"
    if len(sig_bytes) != 64:
        return f"Ed25519 signature must be exactly 64 bytes, got {len(sig_bytes)}"

    signing_input = f"{candidate.protected_b64}.{payload_b64}".encode("ascii")
    if not verify_ed25519(pk_bytes, signing_input, sig_bytes):
        return f"Ed25519 signature verification failed for kid '{kid}'"
    return None


def _decode_and_verify_payload(doc: _ParsedDocument) -> AttestationPayload:
    try:
        payload_bytes = decode_base64url(doc.payload_b64)
    except ValueError as exc:
        raise ValueError("JWS payloadB64 is not valid base64url") from exc
    try:
        payload_str = payload_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("JWS payloadB64 did not decode to valid UTF-8") from exc
    try:
        decoded_val = json.loads(payload_str)
    except json.JSONDecodeError as exc:
        raise ValueError(f"decoded JWS payload is not valid JSON: {exc}") from exc
    if not isinstance(decoded_val, dict):
        raise ValueError("decoded JWS payload must be a JSON object")

    try:
        canonical_b64 = canonicalize_jcs(decoded_val)
    except JcsError as exc:
        raise ValueError(f"payload RFC 8785 JCS canonicalization failed: {exc}") from exc
    if canonical_b64 != payload_str:
        raise ValueError("payloadB64 is not canonical RFC 8785 JCS JSON")

    if doc.inline_payload_val is not None:
        try:
            canonical_inline = canonicalize_jcs(doc.inline_payload_val)
        except JcsError as exc:
            raise ValueError(f"inline payload RFC 8785 JCS canonicalization failed: {exc}") from exc
        if canonical_inline != payload_str:
            raise ValueError("envelope payload does not match canonical RFC 8785 JCS of signed payloadB64")

    schema_version = _required_non_empty_str(decoded_val.get("schemaVersion"), "payload.schemaVersion")
    attestation_id = _required_non_empty_str(decoded_val.get("attestationId"), "payload.attestationId")
    subject_origin = _required_non_empty_str(decoded_val.get("subjectOrigin"), "payload.subjectOrigin")
    suite_version = _required_non_empty_str(decoded_val.get("suiteVersion"), "payload.suiteVersion")
    issued_at = _required_non_empty_str(decoded_val.get("issuedAt"), "payload.issuedAt")
    expires_at = _required_non_empty_str(decoded_val.get("expiresAt"), "payload.expiresAt")
    issuer = _required_non_empty_str(decoded_val.get("issuer"), "payload.issuer")

    spec_versions = decoded_val.get("specVersions")
    if not isinstance(spec_versions, list) or any(not isinstance(v, str) for v in spec_versions):
        raise ValueError("invalid AttestationPayload schema: specVersions must be an array of strings")

    manifest_sha256 = decoded_val.get("manifestSha256")
    if manifest_sha256 is not None and not isinstance(manifest_sha256, str):
        raise ValueError("invalid AttestationPayload schema: manifestSha256 must be a string")

    passed_count = decoded_val.get("passedCount")
    failed_count = decoded_val.get("failedCount")
    if not _is_int(passed_count) or passed_count < 0 or not _is_int(failed_count) or failed_count < 0:
        raise ValueError("invalid AttestationPayload schema: passedCount/failedCount must be non-negative integers")

    results_raw = decoded_val.get("results")
    if not isinstance(results_raw, list):
        raise ValueError("invalid AttestationPayload schema: results must be an array")
    results: list[AttestationTestResult] = []
    for idx, item in enumerate(results_raw):
        if not isinstance(item, dict):
            raise ValueError(f"invalid AttestationPayload schema: results[{idx}] must be an object")
        conf_id = item.get("conformanceId")
        scen_id = item.get("scenarioId")
        spec_ver = item.get("specVersion")
        passed = item.get("passed")
        detail = item.get("detail")
        if (
            not isinstance(conf_id, str)
            or not isinstance(scen_id, str)
            or not isinstance(spec_ver, str)
            or not isinstance(passed, bool)
            or not isinstance(detail, str)
        ):
            raise ValueError(
                f"invalid AttestationPayload schema: results[{idx}] requires conformanceId, scenarioId, specVersion, passed, detail"
            )
        results.append(
            AttestationTestResult(
                conformance_id=conf_id,
                scenario_id=scen_id,
                spec_version=spec_ver,
                passed=passed,
                detail=detail,
            )
        )

    return AttestationPayload(
        schema_version=schema_version,
        attestation_id=attestation_id,
        subject_origin=subject_origin,
        suite_version=suite_version,
        spec_versions=list(spec_versions),
        manifest_sha256=manifest_sha256,
        issued_at=issued_at,
        expires_at=expires_at,
        passed_count=passed_count,
        failed_count=failed_count,
        results=results,
        issuer=issuer,
    )


def _finalize_scrubbed(res: AttestationVerificationResult) -> AttestationVerificationResult:
    res.errors = [redact_text(e) for e in res.errors]
    res.warnings = [redact_text(w) for w in res.warnings]
    return res


def verify_attestation(
    doc_or_compact: str | dict[str, Any],
    jwks: str | dict[str, Any],
    *,
    now_unix_secs: int | None = None,
    clock_skew_secs: int = 0,
    expected_origin: str | None = None,
    expected_issuer: str | None = None,
    max_age_secs: int | None = None,
    required_conformance_ids: Sequence[str] | None = None,
) -> AttestationVerificationResult:
    """Verifies a TinLab signed attestation offline against a public Ed25519 JWKS."""
    res = AttestationVerificationResult(valid=False, signature_valid=False)

    try:
        parsed_jwks = _parse_public_jwks(jwks)
    except ValueError as exc:
        res.errors.append(str(exc))
        return _finalize_scrubbed(res)

    try:
        parsed_doc = _parse_attestation_document(doc_or_compact)
    except ValueError as exc:
        res.errors.append(str(exc))
        return _finalize_scrubbed(res)
    res.format = parsed_doc.format

    candidate_errors: list[str] = []
    for candidate in parsed_doc.signatures:
        err = _verify_single_signature(candidate, parsed_doc.payload_b64, parsed_jwks, res)
        if err is None:
            res.signature_valid = True
            break
        candidate_errors.append(err)

    if not res.signature_valid:
        res.errors.extend(candidate_errors)
        return _finalize_scrubbed(res)

    try:
        payload = _decode_and_verify_payload(parsed_doc)
    except ValueError as exc:
        res.errors.append(str(exc))
        return _finalize_scrubbed(res)

    if payload.schema_version != ATTESTATION_SCHEMA_VERSION:
        res.errors.append(
            f"unsupported schemaVersion '{payload.schema_version}': expected '{ATTESTATION_SCHEMA_VERSION}'"
        )
    if not _ATTESTATION_ID_RE.match(payload.attestation_id):
        res.errors.append("attestationId is empty or invalid")
    if not is_valid_https_origin(payload.subject_origin):
        res.errors.append(
            f"subjectOrigin '{payload.subject_origin}' must be an https:// origin without path/query/credentials"
        )
    if not is_valid_https_origin(payload.issuer):
        res.errors.append(f"issuer '{payload.issuer}' must be an https:// origin")
    if not payload.suite_version.strip():
        res.errors.append("suiteVersion must not be empty")
    if not payload.spec_versions or any(not v.strip() for v in payload.spec_versions):
        res.errors.append("specVersions must contain at least one non-empty revision")
    if payload.manifest_sha256 is not None and not _SHA256_PREFIXED_RE.match(payload.manifest_sha256):
        res.errors.append(f"manifestSha256 '{payload.manifest_sha256}' must match sha256:<64-hex>")

    issued_secs: int | None = None
    expires_secs: int | None = None
    try:
        issued_secs = parse_iso8601_unix_secs(payload.issued_at)
    except ValueError as exc:
        res.errors.append(f"invalid issuedAt: {exc}")
    try:
        expires_secs = parse_iso8601_unix_secs(payload.expires_at)
    except ValueError as exc:
        res.errors.append(f"invalid expiresAt: {exc}")

    if now_unix_secs is not None and (not _is_int(now_unix_secs) or now_unix_secs < 0):
        res.errors.append("invalid now_unix_secs verification constraint")
        return _finalize_scrubbed(res)

    now_secs = int(time.time()) if now_unix_secs is None else int(now_unix_secs)
    skew = max(0, int(clock_skew_secs))

    if issued_secs is not None and expires_secs is not None:
        if expires_secs < issued_secs:
            res.errors.append("expiresAt precedes issuedAt")
        if now_secs + skew < issued_secs:
            res.not_yet_valid = True
            res.errors.append(f"attestation is not yet valid (issuedAt: {payload.issued_at})")
        if now_secs > expires_secs + skew:
            res.expired = True
            res.errors.append(f"attestation expired at {payload.expires_at}")
        if max_age_secs is not None:
            if max_age_secs < 0:
                res.errors.append("invalid maxAgeSecs verification constraint")
            elif now_secs >= issued_secs and now_secs - issued_secs > max_age_secs:
                res.errors.append(
                    f"attestation age ({now_secs - issued_secs}s) exceeds maxAgeSecs ({max_age_secs}s)"
                )

    if not payload.results:
        res.errors.append("attestation payload results[] must not be empty")
    if payload.passed_count == 0:
        res.errors.append("attestation payload passedCount must be greater than zero")

    actual_passed = sum(1 for item in payload.results if item.passed)
    actual_failed = len(payload.results) - actual_passed
    if actual_passed != payload.passed_count or actual_failed != payload.failed_count:
        res.errors.append(
            f"result count mismatch: payload declares passedCount={payload.passed_count} failedCount={payload.failed_count}, "
            f"but results[] has passed={actual_passed} failed={actual_failed}"
        )
    if payload.failed_count > 0 or actual_failed > 0:
        res.errors.append(
            f"attestation contains failing conformance checks (failedCount={payload.failed_count})"
        )

    for idx, item in enumerate(payload.results):
        if not item.conformance_id.strip() or not item.scenario_id.strip() or not item.spec_version.strip():
            res.errors.append(f"results[{idx}] missing conformanceId, scenarioId, or specVersion")

    if expected_origin is not None:
        try:
            norm_origin = _normalize_expected_origin(expected_origin, "expected_origin")
            if payload.subject_origin != norm_origin:
                res.errors.append(
                    f"subjectOrigin '{payload.subject_origin}' does not match expected origin '{norm_origin}'"
                )
        except ValueError as exc:
            res.errors.append(str(exc))

    if expected_issuer is not None:
        try:
            norm_issuer = _normalize_expected_origin(expected_issuer, "expected_issuer")
            if payload.issuer != norm_issuer:
                res.errors.append(
                    f"issuer '{payload.issuer}' does not match expected issuer '{norm_issuer}'"
                )
        except ValueError as exc:
            res.errors.append(str(exc))

    if required_conformance_ids:
        for req_id in required_conformance_ids:
            if not any(item.conformance_id == req_id and item.passed for item in payload.results):
                res.errors.append(f"attestation missing passing required conformanceId '{req_id}'")

    had_secret = False
    scrubbed_results: list[AttestationTestResult] = []
    for item in payload.results:
        if contains_secret_or_canary(item.detail):
            had_secret = True
            scrubbed_results.append(
                AttestationTestResult(
                    conformance_id=item.conformance_id,
                    scenario_id=item.scenario_id,
                    spec_version=item.spec_version,
                    passed=item.passed,
                    detail=redact_text(item.detail),
                )
            )
        else:
            scrubbed_results.append(item)

    if had_secret:
        res.warnings.append(
            "Sensitive secret or canary signature was redacted from attestation result details"
        )

    scrubbed_payload = AttestationPayload(
        schema_version=payload.schema_version,
        attestation_id=payload.attestation_id,
        subject_origin=payload.subject_origin,
        suite_version=payload.suite_version,
        spec_versions=payload.spec_versions,
        manifest_sha256=payload.manifest_sha256,
        issued_at=payload.issued_at,
        expires_at=payload.expires_at,
        passed_count=payload.passed_count,
        failed_count=payload.failed_count,
        results=scrubbed_results,
        issuer=payload.issuer,
    )

    res.schema_version = scrubbed_payload.schema_version
    res.attestation_id = scrubbed_payload.attestation_id
    res.subject_origin = scrubbed_payload.subject_origin
    res.issuer = scrubbed_payload.issuer
    res.suite_version = scrubbed_payload.suite_version
    res.manifest_sha256 = scrubbed_payload.manifest_sha256
    res.issued_at = scrubbed_payload.issued_at
    res.expires_at = scrubbed_payload.expires_at
    res.passed_count = scrubbed_payload.passed_count
    res.failed_count = scrubbed_payload.failed_count
    res.payload = scrubbed_payload

    res.valid = (
        res.signature_valid
        and not res.key_revoked
        and not res.expired
        and not res.not_yet_valid
        and not res.errors
    )

    return _finalize_scrubbed(res)
