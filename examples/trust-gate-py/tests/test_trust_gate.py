from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from tinlab_trust_gate import (  # noqa: E402
    ATTESTATION_JWS_FORMAT,
    ATTESTATION_JWS_TYP,
    ATTESTATION_SCHEMA_VERSION,
    DEFAULT_ATTESTATION_ISSUER,
    MAX_ATTESTATION_BYTES,
    MAX_JCS_SAFE_INTEGER,
    MAX_JWKS_BYTES,
    JcsError,
    TrustGate,
    TrustGateError,
    canonicalize_jcs,
    is_valid_ed25519_public_key,
    parse_iso8601_unix_secs,
    redact_text,
    sha256_jcs_prefixed,
    verify_attestation,
    verify_ed25519,
)
from tinlab_trust_gate.ed25519 import (  # noqa: E402
    BASE_POINT,
    L,
    P,
    _point_mul,
)
from tinlab_trust_gate.gate import _read_bounded_stream  # noqa: E402

RUST_FIXTURE_JWKS = (
    '{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AvGdcn2qFzjOxLSUq0MKNIcLtrI2opf4ltfxkJbxI1s",'
    '"kid":"tinlab-cli-fixture-1","alg":"EdDSA","use":"sig"}],"revokedKids":[]}'
)

RUST_FIXTURE_DOC = (
    '{"format":"tinlab-jws-v1","payload":{"schemaVersion":"tinlab.attestation/v1",'
    '"attestationId":"att_cli_valid_001","subjectOrigin":"https://merchant.example",'
    '"suiteVersion":"2026.11-v2.1","specVersions":["x402-v2","mcp-2026-07-28","a2a-v1.0"],'
    '"manifestSha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",'
    '"issuedAt":"2026-01-01T00:00:00Z","expiresAt":"2099-01-01T00:00:00Z","passedCount":1,'
    '"failedCount":0,"results":[{"conformanceId":"x402.v2.price-spike-1000x",'
    '"scenarioId":"x402-price-spike-1000x","specVersion":"x402-v2","passed":true,'
    '"detail":"Policy refused 1000x spike"}],"issuer":"https://tinlab.dev"},'
    '"protectedHeaderB64":"eyJhbGciOiJFZERTQSIsImtpZCI6InRpbmxhYi1jbGktZml4dHVyZS0xIiwidHlwIjoidGlubGFiLWF0dGVzdGF0aW9uK2p3dCJ9",'
    '"payloadB64":"eyJhdHRlc3RhdGlvbklkIjoiYXR0X2NsaV92YWxpZF8wMDEiLCJleHBpcmVzQXQiOiIyMDk5LTAxLTAxVDAwOjAwOjAwWiIsImZhaWxlZENvdW50IjowLCJpc3N1ZWRBdCI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIiwiaXNzdWVyIjoiaHR0cHM6Ly90aW5sYWIuZGV2IiwibWFuaWZlc3RTaGEyNTYiOiJzaGEyNTY6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsInBhc3NlZENvdW50IjoxLCJyZXN1bHRzIjpbeyJjb25mb3JtYW5jZUlkIjoieDQwMi52Mi5wcmljZS1zcGlrZS0xMDAweCIsImRldGFpbCI6IlBvbGljeSByZWZ1c2VkIDEwMDB4IHNwaWtlIiwicGFzc2VkIjp0cnVlLCJzY2VuYXJpb0lkIjoieDQwMi1wcmljZS1zcGlrZS0xMDAweCIsInNwZWNWZXJzaW9uIjoieDQwMi12MiJ9XSwic2NoZW1hVmVyc2lvbiI6InRpbmxhYi5hdHRlc3RhdGlvbi92MSIsInNwZWNWZXJzaW9ucyI6WyJ4NDAyLXYyIiwibWNwLTIwMjYtMDctMjgiLCJhMmEtdjEuMCJdLCJzdWJqZWN0T3JpZ2luIjoiaHR0cHM6Ly9tZXJjaGFudC5leGFtcGxlIiwic3VpdGVWZXJzaW9uIjoiMjAyNi4xMS12Mi4xIn0",'
    '"signatureB64":"4PuRi_3hO76EAHI0apekmNOHUKpEtK0fE7ZjWpc6DP6PNsEsWwgL4I3O8iq-VwFyIaaPJpb77diPlcFqDJegAQ"}'
)

NOW_SECS = 1_795_540_000  # 2026-11-24
TEST_SEED = bytes([0x42] * 32)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _encode_point_test(point: tuple[int, int, int, int]) -> bytes:
    x_coord, y_coord, z_coord, _ = point
    inv_z = pow(z_coord, P - 2, P)
    x = (x_coord * inv_z) % P
    y = (y_coord * inv_z) % P
    enc = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        enc[31] |= 0x80
    return bytes(enc)


def _sign_test_ed25519(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]

    pk = _encode_point_test(_point_mul(BASE_POINT, scalar))
    r_scalar = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_bytes = _encode_point_test(_point_mul(BASE_POINT, r_scalar))
    k_scalar = int.from_bytes(hashlib.sha512(r_bytes + pk + message).digest(), "little") % L
    s_scalar = (r_scalar + k_scalar * scalar) % L
    return pk, r_bytes + s_scalar.to_bytes(32, "little")


def _sample_payload(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schemaVersion": ATTESTATION_SCHEMA_VERSION,
        "attestationId": "att_py_001",
        "subjectOrigin": "https://merchant.example",
        "suiteVersion": "2026.11-v2.1",
        "specVersions": ["x402-v2", "mcp-2026-07-28", "a2a-v1.0"],
        "manifestSha256": "sha256:" + ("0123456789abcdef" * 4),
        "issuedAt": "2026-11-24T16:00:00Z",
        "expiresAt": "2026-12-24T16:00:00Z",
        "passedCount": 2,
        "failedCount": 0,
        "results": [
            {
                "conformanceId": "x402.v2.price-spike-1000x",
                "scenarioId": "x402-price-spike-1000x",
                "specVersion": "x402-v2",
                "passed": True,
                "detail": "Policy refused 1000x spike",
            },
            {
                "conformanceId": "mcp.2026-07-28.stateless-2026-meta-tamper",
                "scenarioId": "mcp-stateless-2026-meta-tamper",
                "specVersion": "mcp-2026-07-28",
                "passed": True,
                "detail": "Validated _meta protocolVersion negotiation",
            },
        ],
        "issuer": DEFAULT_ATTESTATION_ISSUER,
    }
    base.update(overrides)
    return base


def _sign_envelope(
    seed: bytes,
    kid: str,
    payload: dict[str, object],
    *,
    alg: str = "EdDSA",
    typ: str | None = ATTESTATION_JWS_TYP,
    raw_payload_override: str | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    header: dict[str, object] = {"alg": alg, "kid": kid}
    if typ is not None:
        header["typ"] = typ

    protected_b64 = _b64url_encode(canonicalize_jcs(header).encode("utf-8"))
    payload_str = raw_payload_override if raw_payload_override is not None else canonicalize_jcs(payload)
    payload_b64 = _b64url_encode(payload_str.encode("utf-8"))
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

    pk_bytes, sig_bytes = _sign_test_ed25519(seed, signing_input)
    doc = {
        "format": ATTESTATION_JWS_FORMAT,
        "payload": payload,
        "protectedHeaderB64": protected_b64,
        "payloadB64": payload_b64,
        "signatureB64": _b64url_encode(sig_bytes),
    }
    jwks = {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": _b64url_encode(pk_bytes),
                "kid": kid,
                "alg": "EdDSA",
                "use": "sig",
            }
        ],
        "revokedKids": [],
    }
    return doc, jwks


class Ed25519AndJcsTests(unittest.TestCase):
    def test_rfc8032_test_vectors_and_malleability_checks(self) -> None:
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]

        for sk_hex, pk_hex, msg_hex, sig_hex in vectors:
            sk = bytes.fromhex(sk_hex)
            pk = bytes.fromhex(pk_hex)
            msg = bytes.fromhex(msg_hex)
            sig = bytes.fromhex(sig_hex)

            self.assertTrue(is_valid_ed25519_public_key(pk))
            self.assertTrue(verify_ed25519(pk, msg, sig))
            derived_pk, derived_sig = _sign_test_ed25519(sk, msg)
            self.assertEqual(derived_pk, pk)
            self.assertEqual(derived_sig, sig)

            # Bit flip must fail
            bad_sig = bytearray(sig)
            bad_sig[0] ^= 0x01
            self.assertFalse(verify_ed25519(pk, msg, bytes(bad_sig)))

            # Non-canonical S >= L must fail
            s_val = int.from_bytes(sig[32:], "little") + L
            if s_val < (1 << 256):
                malleable_sig = sig[:32] + s_val.to_bytes(32, "little")
                self.assertFalse(verify_ed25519(pk, msg, malleable_sig))

        # Small-order identity key (0, 1) encoded as 0x01 || 0x00*31 must fail
        small_order_pk = b"\x01" + b"\x00" * 31
        self.assertFalse(is_valid_ed25519_public_key(small_order_pk))
        self.assertFalse(verify_ed25519(small_order_pk, b"abc", b"\x00" * 64))

        # Non-canonical y >= P (0xff * 32 -> y = 2^255 - 1 >= 2^255 - 19) must fail
        non_canon_y = b"\xff" * 32
        self.assertFalse(is_valid_ed25519_public_key(non_canon_y))

    def test_jcs_utf16_order_numbers_and_error_cases(self) -> None:
        canon = canonicalize_jcs(
            {
                "\uE000": 1,
                "\U00010000": 2,
                "negZero": -0.0,
                "one": 1.0,
                "tiny": 1e-6,
                "maxSafe": MAX_JCS_SAFE_INTEGER,
                "minSafe": -MAX_JCS_SAFE_INTEGER,
            }
        )
        self.assertEqual(
            canon,
            '{"maxSafe":9007199254740991,"minSafe":-9007199254740991,"negZero":0,"one":1,"tiny":0.000001,"\U00010000":2,"\uE000":1}',
        )
        for bad_num in (
            float("nan"),
            float("inf"),
            9007199254740992,
            9007199254740993,
            -9007199254740992,
            1e21,
        ):
            with self.assertRaises(JcsError):
                canonicalize_jcs({"bad": bad_num})
        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        with self.assertRaises(JcsError):
            canonicalize_jcs(cyclic)

    def test_shared_cross_language_jcs_vectors(self) -> None:
        vectors_path = PACKAGE_ROOT.parents[1] / "tests" / "vectors" / "jcs.json"
        data = json.loads(vectors_path.read_text(encoding="utf-8"))
        self.assertEqual(MAX_JCS_SAFE_INTEGER, data["maxSafeInteger"])
        self.assertGreater(len(data["valid"]), 0)
        for tc in data["valid"]:
            parsed = json.loads(tc["inputJson"])
            self.assertEqual(canonicalize_jcs(parsed), tc["expectedCanonical"], tc["id"])
            self.assertEqual(sha256_jcs_prefixed(parsed), tc["expectedSha256"], tc["id"])
        self.assertGreater(len(data["invalid"]), 0)
        for tc in data["invalid"]:
            parsed = json.loads(tc["inputJson"])
            with self.assertRaises(JcsError, msg=tc["id"]):
                canonicalize_jcs(parsed)

    def test_shared_cross_language_jws_vectors(self) -> None:
        vectors_path = PACKAGE_ROOT.parents[1] / "tests" / "vectors" / "jws.json"
        data = json.loads(vectors_path.read_text(encoding="utf-8"))
        now_secs = int(data["nowUnixSecs"])
        shared_jwks = data["jwks"]

        self.assertGreater(len(data["valid"]), 0)
        for tc in data["valid"]:
            res = verify_attestation(tc["document"], shared_jwks, now_unix_secs=now_secs)
            self.assertTrue(res.valid, f"{tc['id']}: {res.errors}")
            self.assertTrue(res.signature_valid, tc["id"])
            self.assertEqual(res.format, tc["expectedFormat"], tc["id"])
            self.assertEqual(res.attestation_id, tc["expectedAttestationId"], tc["id"])
            self.assertEqual(res.key_id, tc["expectedKeyId"], tc["id"])

        self.assertGreater(len(data["invalid"]), 0)
        for tc in data["invalid"]:
            jwks_input = tc.get("jwksOverride", shared_jwks)
            res = verify_attestation(tc["document"], jwks_input, now_unix_secs=now_secs)
            self.assertFalse(res.valid, tc["id"])
            if "expectedErrorSubstring" in tc:
                sub = tc["expectedErrorSubstring"]
                self.assertTrue(
                    any(sub in e for e in res.errors),
                    f"{tc['id']}: expected '{sub}' in {res.errors}",
                )
            if tc.get("expectedKeyRevoked"):
                self.assertTrue(res.key_revoked, tc["id"])
            if tc.get("expectedExpired"):
                self.assertTrue(res.expired, tc["id"])
            if tc.get("expectedSignatureValid") is False:
                self.assertFalse(res.signature_valid, tc["id"])

    def test_iso8601_parser(self) -> None:
        self.assertEqual(parse_iso8601_unix_secs("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(
            parse_iso8601_unix_secs("2026-11-24T17:30:00.123Z"),
            parse_iso8601_unix_secs("2026-11-24T18:30:00+01:00"),
        )
        with self.assertRaises(ValueError):
            parse_iso8601_unix_secs("2023-02-29T00:00:00Z")


class VerifyAttestationAndGateTests(unittest.TestCase):
    def test_cross_verifies_rust_signed_att_cli_valid_001_across_all_3_formats(self) -> None:
        # 1. tinlab-jws-v1 envelope
        res_env = verify_attestation(
            RUST_FIXTURE_DOC,
            RUST_FIXTURE_JWKS,
            now_unix_secs=NOW_SECS,
            expected_origin="https://merchant.example",
            expected_issuer="https://tinlab.dev",
            required_conformance_ids=["x402.v2.price-spike-1000x"],
        )
        self.assertTrue(res_env.valid, res_env.errors)
        self.assertTrue(res_env.signature_valid)
        self.assertEqual(res_env.format, ATTESTATION_JWS_FORMAT)
        self.assertEqual(res_env.key_id, "tinlab-cli-fixture-1")
        self.assertEqual(res_env.attestation_id, "att_cli_valid_001")

        # 2. Compact JWS extracted from Rust fixture
        parsed = json.loads(RUST_FIXTURE_DOC)
        compact = f"{parsed['protectedHeaderB64']}.{parsed['payloadB64']}.{parsed['signatureB64']}"
        res_compact = verify_attestation(compact, RUST_FIXTURE_JWKS, now_unix_secs=NOW_SECS)
        self.assertTrue(res_compact.valid, res_compact.errors)
        self.assertEqual(res_compact.format, "compact-jws")

        # 3. General JWS JSON extracted from Rust fixture
        jws_json = json.dumps(
            {
                "payload": parsed["payloadB64"],
                "signatures": [
                    {
                        "protected": parsed["protectedHeaderB64"],
                        "signature": parsed["signatureB64"],
                    }
                ],
            }
        )
        res_jws_json = verify_attestation(jws_json, RUST_FIXTURE_JWKS, now_unix_secs=NOW_SECS)
        self.assertTrue(res_jws_json.valid, res_jws_json.errors)
        self.assertEqual(res_jws_json.format, "jws-json")

        # 4. Flattened JWS JSON and API wrapper {"attestation": ...}
        flattened = json.dumps(
            {
                "payload": parsed["payloadB64"],
                "protected": parsed["protectedHeaderB64"],
                "signature": parsed["signatureB64"],
            }
        )
        res_flat = verify_attestation(flattened, RUST_FIXTURE_JWKS, now_unix_secs=NOW_SECS)
        self.assertTrue(res_flat.valid, res_flat.errors)
        self.assertEqual(res_flat.format, "jws-json-flattened")

        wrapped = json.dumps({"ok": True, "attestation": parsed})
        res_wrapped = verify_attestation(wrapped, RUST_FIXTURE_JWKS, now_unix_secs=NOW_SECS)
        self.assertTrue(res_wrapped.valid, res_wrapped.errors)
        self.assertEqual(res_wrapped.format, ATTESTATION_JWS_FORMAT)

    def test_rejects_tampered_noncanonical_bad_alg_revoked_private_d_and_claims(self) -> None:
        payload = _sample_payload()
        doc, jwks = _sign_envelope(TEST_SEED, "k1", payload)

        # Tampered signature
        tampered_sig_doc = dict(doc)
        sig_bytes = bytearray(base64.urlsafe_b64decode(doc["signatureB64"] + "=="))  # type: ignore[operator]
        sig_bytes[0] ^= 0xFF
        tampered_sig_doc["signatureB64"] = _b64url_encode(bytes(sig_bytes))
        res_bad_sig = verify_attestation(tampered_sig_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_bad_sig.valid)
        self.assertFalse(res_bad_sig.signature_valid)

        # Tampered inline payload
        tampered_inline = dict(doc)
        tampered_inline["payload"] = _sample_payload(subjectOrigin="https://evil.example")
        res_inline = verify_attestation(tampered_inline, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_inline.valid)
        self.assertIsNone(res_inline.payload)

        # Non-canonical whitespace in payloadB64
        non_canon_doc, _ = _sign_envelope(
            TEST_SEED,
            "k1",
            payload,
            raw_payload_override=json.dumps(payload, indent=2),
        )
        res_non_canon = verify_attestation(non_canon_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_non_canon.valid)
        self.assertTrue(any("canonical RFC 8785 JCS" in e for e in res_non_canon.errors))

        # alg: "none", alg: "HS256", missing typ, wrong typ
        none_doc, _ = _sign_envelope(TEST_SEED, "k1", payload, alg="none")
        res_none = verify_attestation(none_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_none.valid)
        self.assertTrue(any("EdDSA" in e for e in res_none.errors))

        hs_doc, _ = _sign_envelope(TEST_SEED, "k1", payload, alg="HS256")
        res_hs = verify_attestation(hs_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_hs.valid)
        self.assertTrue(any("EdDSA" in e for e in res_hs.errors))

        no_typ_doc, _ = _sign_envelope(TEST_SEED, "k1", payload, typ=None)
        res_no_typ = verify_attestation(no_typ_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_no_typ.valid)
        self.assertTrue(any("typ" in e for e in res_no_typ.errors))

        bad_typ_doc, _ = _sign_envelope(TEST_SEED, "k1", payload, typ="JWT")
        res_bad_typ = verify_attestation(bad_typ_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_bad_typ.valid)
        self.assertTrue(any("typ" in e for e in res_bad_typ.errors))

        # max_age_secs and expected_issuer checks
        res_max_age = verify_attestation(doc, jwks, now_unix_secs=NOW_SECS, max_age_secs=300)
        self.assertFalse(res_max_age.valid)
        self.assertTrue(any("maxAgeSecs" in e for e in res_max_age.errors))

        res_bad_issuer = verify_attestation(
            doc, jwks, now_unix_secs=NOW_SECS, expected_issuer="https://rogue-issuer.example"
        )
        self.assertFalse(res_bad_issuer.valid)
        self.assertTrue(any("expected issuer" in e for e in res_bad_issuer.errors))

        # Revoked via revokedKids and key.revoked
        jwks_rev_list = {"keys": jwks["keys"], "revokedKids": ["k1"]}
        res_rev_1 = verify_attestation(doc, jwks_rev_list, now_unix_secs=NOW_SECS)
        self.assertFalse(res_rev_1.valid)
        self.assertTrue(res_rev_1.key_revoked)

        rev_key = dict(jwks["keys"][0])  # type: ignore[index]
        rev_key["revoked"] = True
        res_rev_2 = verify_attestation(doc, {"keys": [rev_key]}, now_unix_secs=NOW_SECS)
        self.assertFalse(res_rev_2.valid)
        self.assertTrue(res_rev_2.key_revoked)

        # Private 'd' in JWKS
        priv_key = dict(jwks["keys"][0])  # type: ignore[index]
        priv_key["d"] = "forbidden-private-d"
        res_priv_d = verify_attestation(doc, {"keys": [priv_key]}, now_unix_secs=NOW_SECS)
        self.assertFalse(res_priv_d.valid)
        self.assertTrue(any("private key material" in e for e in res_priv_d.errors))

        # Expired and future issuedAt
        res_expired = verify_attestation(doc, jwks, now_unix_secs=NOW_SECS + 45 * 86_400)
        self.assertFalse(res_expired.valid)
        self.assertTrue(res_expired.expired)

        res_future = verify_attestation(doc, jwks, now_unix_secs=NOW_SECS - 45 * 86_400)
        self.assertFalse(res_future.valid)
        self.assertTrue(res_future.not_yet_valid)

        # Missing conformanceId and failedCount > 0 with secret scrubbing
        res_missing_conf = verify_attestation(
            doc,
            jwks,
            now_unix_secs=NOW_SECS,
            required_conformance_ids=["a2a.v1.secret-canary-leak"],
        )
        self.assertFalse(res_missing_conf.valid)

        fail_payload = _sample_payload(
            passedCount=1,
            failedCount=1,
            results=[
                {
                    "conformanceId": "x402.v2.price-spike-1000x",
                    "scenarioId": "x402-price-spike-1000x",
                    "specVersion": "x402-v2",
                    "passed": True,
                    "detail": (
                        "sk_live_1234567890abcdef Bearer tok_secret_xyz "
                        "TINLAB_CANARY_test_999 https://user:superpass@merchant.example"
                    ),
                },
                {
                    "conformanceId": "a2a.v1.secret-canary-leak",
                    "scenarioId": "a2a-secret-canary-leak",
                    "specVersion": "a2a-v1.0",
                    "passed": False,
                    "detail": "Leaked canary",
                },
            ],
        )
        fail_doc, _ = _sign_envelope(TEST_SEED, "k1", fail_payload)
        res_fail = verify_attestation(fail_doc, jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_fail.valid)
        self.assertEqual(res_fail.failed_count, 1)
        assert res_fail.payload is not None
        scrubbed = res_fail.payload.results[0].detail
        self.assertNotIn("sk_live_1234567890abcdef", scrubbed)
        self.assertNotIn("tok_secret_xyz", scrubbed)
        self.assertNotIn("TINLAB_CANARY_test_999", scrubbed)
        self.assertNotIn("superpass", scrubbed)

        # Size limits
        res_over_doc = verify_attestation("a" * (MAX_ATTESTATION_BYTES + 1), jwks, now_unix_secs=NOW_SECS)
        self.assertFalse(res_over_doc.valid)
        res_over_jwks = verify_attestation(doc, "b" * (MAX_JWKS_BYTES + 1), now_unix_secs=NOW_SECS)
        self.assertFalse(res_over_jwks.valid)

    def test_trust_gate_fail_closed_zero_calls_vs_audit_only_warning(self) -> None:
        calls: list[str] = []

        def spy_transport(url: str, **kwargs: object) -> tuple[int, dict[str, str], bytes]:
            _ = kwargs
            calls.append(url)
            return (200, {"content-type": "application/json"}, b'{"ok":true}')

        passing_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={"https://merchant.example": RUST_FIXTURE_DOC},
            required_issuer="https://tinlab.dev",
            required_conformance_ids=["x402.v2.price-spike-1000x"],
            now_unix_secs=NOW_SECS,
        )
        status, _, body = passing_gate.call_url("https://merchant.example/mcp", transport=spy_transport)
        self.assertEqual(status, 200)
        self.assertEqual(body, b'{"ok":true}')
        self.assertEqual(len(calls), 1)

        calls.clear()
        blocking_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={"https://merchant.example": RUST_FIXTURE_DOC},
            now_unix_secs=NOW_SECS,
        )
        with self.assertRaises(TrustGateError):
            blocking_gate.call_url("https://untrusted.example/pay", transport=spy_transport)
        self.assertEqual(len(calls), 0)

        with self.assertRaises(TrustGateError) as cred_ctx:
            blocking_gate.call_url(
                "https://alice:supersecretpass@merchant.example/mcp",
                transport=spy_transport,
            )
        self.assertNotIn("supersecretpass", str(cred_ctx.exception))
        self.assertEqual(len(calls), 0)

        warnings: list[str] = []
        audit_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={},
            mode="audit_only",
            now_unix_secs=NOW_SECS,
            on_audit_warn=lambda ev: warnings.append(f"{ev['origin']}:{ev['error'].code}"),
        )
        st_audit, _, _ = audit_gate.call_url("https://untrusted.example/pay", transport=spy_transport)
        self.assertEqual(st_audit, 200)
        self.assertEqual(len(calls), 1)
        self.assertEqual(warnings, ["https://untrusted.example:INVALID_SIGNATURE"])

    def test_trust_gate_discovery_https_and_loopback_http(self) -> None:
        discovery_calls: list[str] = []

        def fake_discovery(url: str, **kwargs: object) -> tuple[int, dict[str, str], bytes]:
            _ = kwargs
            discovery_calls.append(url)
            if url == "http://127.0.0.1:8787/.well-known/jwks.json":
                return (200, {}, RUST_FIXTURE_JWKS.encode("utf-8"))
            if url == "https://merchant.example/.well-known/tinlab-attestation.json":
                return (200, {}, RUST_FIXTURE_DOC.encode("utf-8"))
            return (404, {}, b"not found")

        strict_gate = TrustGate(
            jwks_url="http://127.0.0.1:8787/.well-known/jwks.json",
            discovery_transport=fake_discovery,
            now_unix_secs=NOW_SECS,
        )
        res_strict = strict_gate.verify_origin("https://merchant.example")
        self.assertFalse(res_strict.valid)
        self.assertEqual(len(discovery_calls), 0)

        loopback_gate = TrustGate(
            jwks_url="http://127.0.0.1:8787/.well-known/jwks.json",
            allow_insecure_http=True,
            discovery_transport=fake_discovery,
            now_unix_secs=NOW_SECS,
        )
        res_ok = loopback_gate.verify_origin("https://merchant.example")
        self.assertTrue(res_ok.valid, res_ok.errors)
        self.assertEqual(len(discovery_calls), 2)

        # Non-loopback HTTP remains blocked even with allow_insecure_http=True
        transport_calls: list[str] = []
        with self.assertRaises(TrustGateError):
            loopback_gate.call_url(
                "http://merchant.example/mcp",
                transport=lambda u, **kw: transport_calls.append(u),
            )
        self.assertEqual(len(transport_calls), 0)

    def test_security_hardening_guards(self) -> None:
        # 1. Deep JCS nesting rejected (> 64)
        nested: dict[str, object] = {}
        cur: dict[str, object] = nested
        for _ in range(70):
            nxt: dict[str, object] = {}
            cur["a"] = nxt
            cur = nxt
        with self.assertRaises(JcsError):
            canonicalize_jcs(nested)

        # 2. JWS crit and b64=false headers rejected
        def b64u(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        payload_b64 = b64u(b'{"schemaVersion":"tinlab.attestation.v1"}')
        sig_b64 = b64u(b"\x00" * 64)
        for bad_hdr in (
            {"alg": "EdDSA", "typ": ATTESTATION_JWS_TYP, "kid": "tinlab-cli-fixture-1", "crit": ["exp"]},
            {"alg": "EdDSA", "typ": ATTESTATION_JWS_TYP, "kid": "tinlab-cli-fixture-1", "b64": False},
        ):
            compact_jws = f"{b64u(json.dumps(bad_hdr).encode('utf-8'))}.{payload_b64}.{sig_b64}"
            res_hdr = verify_attestation(compact_jws, RUST_FIXTURE_JWKS)
            self.assertFalse(res_hdr.valid)
            self.assertTrue(
                any("crit" in err or "b64" in err for err in res_hdr.errors),
                res_hdr.errors,
            )

        # 3. Invalid clock timestamp raises INVALID_CLOCK
        bad_clock_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={"https://merchant.example": RUST_FIXTURE_DOC},
            now_unix_secs=float("nan"),  # type: ignore[arg-type]
        )
        with self.assertRaises(TrustGateError) as nan_ctx:
            bad_clock_gate.verify_origin("https://merchant.example")
        self.assertEqual(nan_ctx.exception.code, "INVALID_CLOCK")

        neg_clock_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={"https://merchant.example": RUST_FIXTURE_DOC},
            now_unix_secs=-1,
        )
        with self.assertRaises(TrustGateError) as neg_ctx:
            neg_clock_gate.verify_origin("https://merchant.example")
        self.assertEqual(neg_ctx.exception.code, "INVALID_CLOCK")

        # 4. SSRF hosts blocked even in audit_only mode
        calls: list[str] = []
        audit_gate = TrustGate(
            jwks=RUST_FIXTURE_JWKS,
            attestations={},
            mode="audit_only",
            now_unix_secs=1700000000,
        )
        for ssrf_url in (
            "https://100.64.0.1/mcp",
            "https://[2001::1]/mcp",
            "https://169.254.169.254/latest",
            "https://127.1/mcp",
            "https://0177.0.0.1/mcp",
            "https://[64:ff9b::127.0.0.1]/mcp",
            "https://[64:ff9b:1::1]/mcp",
            "https://192.0.0.1/mcp",
            "https://192.88.99.1/mcp",
        ):
            with self.assertRaises(TrustGateError) as ssrf_ctx:
                audit_gate.call_url(ssrf_url, transport=lambda u, **kw: calls.append(u))
            self.assertEqual(ssrf_ctx.exception.code, "BLOCKED_HOST")
        self.assertEqual(len(calls), 0)

        scrubbed = redact_text(
            "X-TinLab-Admin-Token: adm_secret\n"
            "X-TinLab-Internal-Secret: int_secret\n"
            "X-TinLab-Attest-Secret: att_secret\n"
            "tl_live_0123456789abcdef tl_test_fedcba9876543210 whsec_webhooksecret1234"
        )
        for leaked in (
            "adm_secret",
            "int_secret",
            "att_secret",
            "tl_live_0123456789abcdef",
            "tl_test_fedcba9876543210",
            "whsec_webhooksecret1234",
        ):
            self.assertNotIn(leaked, scrubbed)

        # 5. Streaming byte limit rejects oversized payloads incrementally
        self.assertEqual(_read_bounded_stream(io.BytesIO(b"hello"), 10), b"hello")
        with self.assertRaises(ValueError):
            _read_bounded_stream(io.BytesIO(b"x" * 20000), 1024)

    def test_redaction_parity_with_tinlab_core(self) -> None:
        raw = "\n".join(
            [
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
            ]
        )
        scrubbed = redact_text(raw)
        for secret in (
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
        ):
            self.assertNotIn(secret, scrubbed)
        self.assertIn('"ok":"keep"', scrubbed)
        self.assertIn("&safe=ok", scrubbed)
        self.assertIn("[REDACTED_CANARY]", scrubbed)
        self.assertEqual(redact_text(scrubbed), scrubbed)


if __name__ == "__main__":
    unittest.main()
