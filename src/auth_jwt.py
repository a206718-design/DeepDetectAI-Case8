"""Flaw 5 Remediation (CWE-347 / CWE-798): Strict JWT Verification.

Algorithm note:
- This zero-dependency Python stdlib lab reference uses HS256 with a >=32-byte signing key
  injected strictly from the runtime environment variable DEEPDETECT_JWT_SECRET (zero
  hardcoded secrets).
- For production multi-service architectures, upgrade to asymmetric RS256 or EdDSA managed
  through a dedicated KMS / secret manager (e.g., AWS KMS, HashiCorp Vault).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict

ALLOWED_ALGORITHMS = {"HS256"}
ENV_SECRET_KEY = "DEEPDETECT_JWT_SECRET"


class JwtVerificationError(Exception):
    """Raised when a JWT fails algorithm, signature, or expiration checks (returns HTTP 401)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = 401


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _get_runtime_signing_key() -> bytes:
    secret = os.environ.get(ENV_SECRET_KEY, "")
    if len(secret) < 32:
        raise JwtVerificationError("Runtime signing secret is missing or insufficiently strong.")
    return secret.encode("utf-8")


def issue_jwt(claims: Dict[str, Any], ttl_seconds: int = 900) -> str:
    """Issue a signed HS256 JWT using the runtime environment secret."""
    if ttl_seconds <= 0:
        raise JwtVerificationError("Token TTL must be positive.")
    key = _get_runtime_signing_key()
    now = int(time.time())
    payload = {**claims, "iat": now, "exp": now + ttl_seconds}
    header = {"alg": "HS256", "typ": "JWT"}

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_jwt(token: str) -> Dict[str, Any]:
    """Verify JWT structure, explicit algorithm allowlist, signature, and expiration.

    Explicitly blocks 'alg': 'none', unsigned tokens, tampered signatures, and expired tokens.
    """
    if not isinstance(token, str) or token.count(".") != 2:
        raise JwtVerificationError("Malformed JWT structure.")

    header_b64, payload_b64, sig_b64 = token.split(".")
    if not sig_b64:
        raise JwtVerificationError("Unsigned JWT rejected.")

    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise JwtVerificationError("Invalid base64url or JSON encoding in JWT.") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JwtVerificationError("JWT header and payload must be JSON objects.")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg.lower() == "none" or alg not in ALLOWED_ALGORITHMS:
        raise JwtVerificationError(f"InvalidAlgorithmError: algorithm '{alg}' is not permitted.")

    key = _get_runtime_signing_key()
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise JwtVerificationError("Invalid signature encoding.") from exc

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise JwtVerificationError("InvalidSignatureError: JWT signature verification failed.")

    now = int(time.time())
    exp = payload.get("exp")
    if not isinstance(exp, int) or isinstance(exp, bool) or exp <= now:
        raise JwtVerificationError("TokenExpiredError: JWT has expired.")

    iat = payload.get("iat")
    if iat is not None and (not isinstance(iat, int) or isinstance(iat, bool) or iat > now + 60):
        raise JwtVerificationError("InvalidTokenError: invalid 'iat' claim.")

    return payload
