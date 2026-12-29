"""Flaw 2 Remediation (CWE-639): Complete Mediation for Forensic Report Retrieval (BOLA Prevention)."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict


class ReportNotFoundError(Exception):
    """Raised when a report does not exist or belongs to another tenant/user (returns HTTP 404)."""

    def __init__(self, message: str = "Forensic report not found.") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = 404


def get_forensic_report(
    conn: sqlite3.Connection,
    report_id: int,
    authenticated_tenant_id: str,
    authenticated_user_id: str,
) -> Dict[str, Any]:
    """Enforce object-level authorization bound to verified tenant_id and owner_user_id.

    Returns HTTP 404 (not 403) when a record is missing or owned by another tenant/user,
    preventing report ID enumeration and leaking zero biometric bytes.
    """
    if not authenticated_tenant_id or not authenticated_user_id:
        raise ReportNotFoundError()

    if isinstance(report_id, bool):
        raise ReportNotFoundError()
    try:
        parsed_id = int(report_id)
    except (TypeError, ValueError) as exc:
        raise ReportNotFoundError() from exc

    if parsed_id <= 0:
        raise ReportNotFoundError()

    cursor = conn.execute(
        "SELECT report_id, tenant_id, owner_user_id, media_hash, deepfake_probability, biometric_summary "
        "FROM forensic_reports "
        "WHERE report_id = ? AND tenant_id = ? AND owner_user_id = ?",
        (parsed_id, authenticated_tenant_id, authenticated_user_id),
    )
    row = cursor.fetchone()
    if row is None:
        raise ReportNotFoundError()

    return {
        "report_id": row[0],
        "tenant_id": row[1],
        "owner_user_id": row[2],
        "media_hash": row[3],
        "deepfake_probability": row[4],
        "biometric_summary": row[5],
    }
