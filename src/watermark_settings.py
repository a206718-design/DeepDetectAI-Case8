"""Flaw 6 Remediation (CWE-352): Anti-CSRF Defense for Watermark Administrative Policy."""

from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from typing import Dict


class CsrfValidationError(Exception):
    """Raised when a state-changing request fails Origin, CSRF token, or role checks (HTTP 403)."""

    def __init__(self, message: str = "CSRF token missing or invalid.") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = 403


@dataclass
class SessionContext:
    session_id: str
    tenant_id: str
    role: str
    csrf_token: str
    cookie_attributes: str = "SameSite=Strict; HttpOnly; Secure"


def create_secure_session(tenant_id: str, role: str) -> SessionContext:
    """Create an authenticated session with SameSite=Strict cookie policy and per-session CSRF token."""
    return SessionContext(
        session_id=secrets.token_urlsafe(24),
        tenant_id=tenant_id,
        role=role,
        csrf_token=secrets.token_urlsafe(32),
    )


def update_watermark_policy(
    session: SessionContext,
    provided_csrf_token: str | None,
    origin_header: str | None,
    allowed_origin: str,
    watermark_enabled: bool,
    policy_store: Dict[str, bool],
) -> Dict[str, object]:
    """Validate Origin header, constant-time X-CSRF-Token, and admin role before state change."""
    if not origin_header or origin_header != allowed_origin:
        raise CsrfValidationError("Cross-origin request blocked by Origin policy.")

    if not provided_csrf_token or not hmac.compare_digest(session.csrf_token, provided_csrf_token):
        raise CsrfValidationError("Invalid or missing X-CSRF-Token header.")

    if session.role != "admin":
        raise CsrfValidationError("Administrative role required to update watermark policy.")

    policy_store[session.tenant_id] = bool(watermark_enabled)
    return {
        "tenant_id": session.tenant_id,
        "watermark_enabled": policy_store[session.tenant_id],
        "cookie_policy": session.cookie_attributes,
    }
