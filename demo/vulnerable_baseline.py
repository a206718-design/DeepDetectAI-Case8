"""
DELIBERATELY VULNERABLE BASELINE (BEFORE REMEDIATION) — ISOLATED LAB FIXTURE ONLY.
DO NOT DEPLOY TO PRODUCTION. Retained strictly for BEFORE vs. AFTER verification
and SAST baseline triage in demo/run_verification.py and docs/SAST_AUDIT_REPORT.md.
"""

from __future__ import annotations

import base64
import json
import pickle
import sqlite3
from typing import Any, Dict, List

# Flaw 5 (BEFORE - CWE-798): Intentional hardcoded secret fixture for Gitleaks triage
HARDCODED_JWT_SECRET = "deepdetect_secret_key_2026"


def vuln_upload_model(filename: str, payload: bytes) -> Dict[str, Any]:
    """Flaw 1 (BEFORE - CWE-502): Unsafe pickle.loads() with no format validation."""
    obj = pickle.loads(payload)  # intentional vulnerable fixture
    return {"status": 200, "filename": filename, "deserialized_output": str(obj)}


def vuln_get_forensic_report(conn: sqlite3.Connection, report_id: int) -> Dict[str, Any]:
    """Flaw 2 (BEFORE - CWE-639): Missing tenant_id / owner_user_id check (BOLA)."""
    row = conn.execute(
        "SELECT report_id, tenant_id, owner_user_id, media_hash, deepfake_probability, biometric_summary "
        "FROM forensic_reports WHERE report_id = ?",
        (report_id,),
    ).fetchone()
    if not row:
        return {"status": 404}
    return {
        "status": 200,
        "report_id": row[0],
        "tenant_id": row[1],
        "owner_user_id": row[2],
        "biometric_summary": row[5],
    }


def vuln_search_media(conn: sqlite3.Connection, tenant_id: str, query: str) -> List[Dict[str, Any]]:
    """Flaw 3 (BEFORE - CWE-89): Dynamic SQL f-string interpolation enabling SQL injection."""
    sql = (
        f"SELECT media_id, tenant_id, filename, classification FROM media_assets "
        f"WHERE tenant_id = '{tenant_id}' AND filename LIKE '%{query}%'"
    )
    rows = conn.execute(sql).fetchall()
    return [
        {"media_id": r[0], "tenant_id": r[1], "filename": r[2], "classification": r[3]}
        for r in rows
    ]


def vuln_verify_url(raw_url: str) -> Dict[str, Any]:
    """Flaw 4 (BEFORE - CWE-78 / CWE-918): Unsanitized shell command string & no SSRF IP filter."""
    shell_cmd = f"ffmpeg -i {raw_url} -frames:v 1 /tmp/frame.jpg"
    return {
        "status": 200,
        "constructed_shell_command": shell_cmd,
        "ssrf_reached_imds": "169.254.169.254" in raw_url,
        "shell_injection_triggered": any(c in raw_url for c in (";", "|", "$(")),
    }


def vuln_verify_jwt(token: str) -> Dict[str, Any]:
    """Flaw 5 (BEFORE - CWE-347): Trusts unsigned alg='none' JWT without signature check."""
    header_b64, payload_b64, _ = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(header_b64 + "==").decode("utf-8"))
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "==").decode("utf-8"))
    return {
        "status": 200,
        "authenticated": True,
        "alg": header.get("alg"),
        "claims": payload,
    }


def vuln_update_watermark(tenant_id: str, enabled: bool, policy_store: Dict[str, bool]) -> Dict[str, Any]:
    """Flaw 6 (BEFORE - CWE-352): Accepts cross-origin state change with no CSRF token/Origin check."""
    policy_store[tenant_id] = enabled
    return {"status": 200, "tenant_id": tenant_id, "watermark_enabled": policy_store[tenant_id]}
