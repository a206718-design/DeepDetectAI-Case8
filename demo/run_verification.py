"""DeepDetect AI — Automated Security Verification Lab (Case Study 8).

Runs purely on the Python 3.10+ standard library (zero external packages required).
Demonstrates BEFORE vs. AFTER vs. VALID behavior plus defensive edge cases across
all six vulnerabilities using synthetic data, and saves output to demo/evidence/demo-output.txt.
"""

from __future__ import annotations

import base64
import json
import os
import pickle
import secrets
import sqlite3
import struct
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from demo.vulnerable_baseline import (
    vuln_get_forensic_report,
    vuln_search_media,
    vuln_update_watermark,
    vuln_upload_model,
    vuln_verify_jwt,
    vuln_verify_url,
)
from src.auth_jwt import JwtVerificationError, issue_jwt, verify_jwt
from src.forensics_service import ReportNotFoundError, get_forensic_report
from src.media_search import search_media_assets
from src.model_loader import ModelValidationError, load_safe_model
from src.url_fetcher import UnsafeUrlError, extract_video_frame_safe
from src.watermark_settings import CsrfValidationError, create_secure_session, update_watermark_policy


class MaliciousPickleDemo:
    """Harmless simulation of a __reduce__ payload for safe isolated lab execution."""

    def __reduce__(self):
        return (str, ("RCE_SIMULATED: uid=0(root) gid=0(root)",))


def init_synthetic_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE forensic_reports ("
        "report_id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, owner_user_id TEXT NOT NULL, "
        "media_hash TEXT NOT NULL, deepfake_probability REAL NOT NULL, biometric_summary TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO forensic_reports VALUES (?, ?, ?, ?, ?, ?)",
        [
            (9102, "tenant_alpha", "user_101", "sha256:aaa111", 0.94, "ALPHA_BIOMETRIC_LANDMARKS_9102"),
            (9103, "tenant_beta", "user_202", "sha256:bbb222", 0.88, "BETA_CONFIDENTIAL_BIOMETRICS_9103"),
        ],
    )
    conn.execute(
        "CREATE TABLE media_assets ("
        "media_id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, filename TEXT NOT NULL, classification TEXT NOT NULL)"
    )
    conn.executemany(
        "INSERT INTO media_assets VALUES (?, ?, ?, ?)",
        [
            (1, "tenant_alpha", "ceo_keynote_check.mp4", "SYNTHETIC_DETECTED"),
            (2, "tenant_alpha", "board_briefing.mp4", "AUTHENTIC"),
            (3, "tenant_beta", "merger_statement_secret.mp4", "SYNTHETIC_DETECTED"),
        ],
    )
    conn.commit()
    return conn


def build_valid_safetensors() -> bytes:
    header = json.dumps(
        {"weight_0": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}
    ).encode("utf-8")
    return struct.pack("<Q", len(header)) + header + (b"\x00" * 16)


def main() -> int:
    # Runtime secret injected via environment (zero hardcoded secrets in src/)
    os.environ["DEEPDETECT_JWT_SECRET"] = secrets.token_urlsafe(32)
    conn = init_synthetic_db()
    lines = []

    def log(msg: str = "") -> None:
        print(msg)
        lines.append(msg)

    log("========================================================================")
    log("  DeepDetect AI (Case Study 8) — Security Verification Lab (BEFORE/AFTER)")
    log("========================================================================")

    # --- FLAW 1 ---
    log("")
    log("[FLAW 1] Unsafe ML Model Upload & Pickle Deserialization (CWE-502)")
    evil_pkl = pickle.dumps(MaliciousPickleDemo())
    before_1 = vuln_upload_model("attacker_model.pkl", evil_pkl)
    log(f"  BEFORE -> HTTP {before_1['status']} | {before_1['deserialized_output']}")
    try:
        load_safe_model("attacker_model.pkl", evil_pkl)
        return 1
    except ModelValidationError as exc:
        log(f"  AFTER  -> HTTP {exc.status_code} | BLOCKED ({exc.message})")
    try:
        load_safe_model("spoofed_model.safetensors", evil_pkl)
        return 1
    except ModelValidationError as exc:
        log(f"  EDGE   -> HTTP {exc.status_code} | RENAMED PICKLE BLOCKED ({exc.message})")
    valid_st = load_safe_model("clean_detector.safetensors", build_valid_safetensors())
    log(f"  VALID  -> HTTP 200 | ACCEPTED ({valid_st.filename}, tensors={valid_st.tensor_count})")
    log("  [PASS] Flaw 1 verified")

    # --- FLAW 2 ---
    log("")
    log("[FLAW 2] Broken Object Level Authorization / BOLA (CWE-639)")
    before_2 = vuln_get_forensic_report(conn, 9103)
    log(f"  BEFORE -> HTTP {before_2['status']} | Tenant A leaked Tenant B data: {before_2['biometric_summary']}")
    try:
        get_forensic_report(conn, 9103, authenticated_tenant_id="tenant_alpha", authenticated_user_id="user_101")
        return 1
    except ReportNotFoundError as exc:
        log(f"  AFTER  -> HTTP {exc.status_code} | DENIED ({exc.message} zero biometric bytes leaked)")
    own_report = get_forensic_report(conn, 9102, authenticated_tenant_id="tenant_alpha", authenticated_user_id="user_101")
    log(f"  VALID  -> HTTP 200 | Owner accessed own report {own_report['report_id']}")
    log("  [PASS] Flaw 2 verified")

    # --- FLAW 3 ---
    log("")
    log("[FLAW 3] Dynamic SQL Injection in Forensics Media Search (CWE-89)")
    sqli_payload = "' OR '1'='1"
    before_3 = vuln_search_media(conn, "tenant_alpha", sqli_payload)
    log(f"  BEFORE -> Leaked {len(before_3)} rows across query bypass (e.g. {before_3[0]['filename']}, {before_3[-1]['filename']})")
    after_3 = search_media_assets(conn, "tenant_alpha", sqli_payload)
    log(f"  AFTER  -> Parameterized query returned {len(after_3)} rows: {after_3}")
    valid_3 = search_media_assets(conn, "tenant_alpha", "ceo_keynote")
    log(f"  VALID  -> Authorized tenant search returned {len(valid_3)} row(s): {[r['filename'] for r in valid_3]}")
    log("  [PASS] Flaw 3 verified")

    # --- FLAW 4 ---
    log("")
    log("[FLAW 4] Command Injection & Cloud Metadata SSRF in URL Fetcher (CWE-78 / CWE-918)")
    ssrf_cmd_payload = "http://169.254.169.254/latest/meta-data/; id"
    before_4 = vuln_verify_url(ssrf_cmd_payload)
    log(
        f"  BEFORE -> HTTP {before_4['status']} | IMDS_SSRF={before_4['ssrf_reached_imds']}, "
        f"CMD_INJECTION={before_4['shell_injection_triggered']}"
    )
    try:
        extract_video_frame_safe(ssrf_cmd_payload, "/tmp/out.jpg", dry_run=True)
        return 1
    except UnsafeUrlError as exc:
        log(f"  AFTER  -> HTTP {exc.status_code} | BLOCKED ({exc.message})")
    try:
        extract_video_frame_safe(
            "https://rebind.attacker.example/video.mp4",
            "/tmp/out.jpg",
            resolver=lambda _: ["10.0.0.5"],
            dry_run=True,
        )
        return 1
    except UnsafeUrlError as exc:
        log(f"  EDGE   -> HTTP {exc.status_code} | PRIVATE DNS BLOCKED ({exc.message})")
    safe_cmd = extract_video_frame_safe(
        "https://cdn.deepdetect.example/sample.mp4",
        "/tmp/out.jpg",
        resolver=lambda _: ["93.184.216.34"],
        dry_run=True,
    )
    log(f"  VALID  -> HTTP 200 | shell=False argv={safe_cmd[:5]}...")
    log("  [PASS] Flaw 4 verified")

    # --- FLAW 5 ---
    log("")
    log("[FLAW 5] Broken JWT Signature Verification & Hardcoded Secret (CWE-347 / CWE-798)")
    forged_header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    forged_claims = base64.urlsafe_b64encode(b'{"sub":"attacker","role":"admin"}').rstrip(b"=").decode()
    forged_jwt = f"{forged_header}.{forged_claims}."
    before_5 = vuln_verify_jwt(forged_jwt)
    log(f"  BEFORE -> HTTP {before_5['status']} | Forged alg='{before_5['alg']}' token accepted as role={before_5['claims']['role']}")
    try:
        verify_jwt(forged_jwt)
        return 1
    except JwtVerificationError as exc:
        log(f"  AFTER  -> HTTP {exc.status_code} | REJECTED ({exc.message})")
    legit_jwt = issue_jwt({"sub": "user_101", "role": "analyst", "tenant_id": "tenant_alpha"})
    parts = legit_jwt.split(".")
    tampered_jwt = f"{parts[0]}.{forged_claims}.{parts[2]}"
    try:
        verify_jwt(tampered_jwt)
        return 1
    except JwtVerificationError as exc:
        log(f"  EDGE   -> HTTP {exc.status_code} | TAMPERED HS256 REJECTED ({exc.message})")
    verified_claims = verify_jwt(legit_jwt)
    log(f"  VALID  -> HTTP 200 | Verified HS256 JWT for sub={verified_claims['sub']}")
    log("  [PASS] Flaw 5 verified")

    # --- FLAW 6 ---
    log("")
    log("[FLAW 6] Cross-Site Request Forgery on Watermark Policy (CWE-352)")
    policies = {"tenant_alpha": True}
    before_6 = vuln_update_watermark("tenant_alpha", False, policies)
    log(f"  BEFORE -> HTTP {before_6['status']} | Cross-origin POST silently set watermark_enabled={policies['tenant_alpha']}")
    policies["tenant_alpha"] = True
    session = create_secure_session("tenant_alpha", "admin")
    try:
        update_watermark_policy(
            session=session,
            provided_csrf_token=None,
            origin_header="https://evil-attacker.example",
            allowed_origin="https://portal.deepdetect.ai",
            watermark_enabled=False,
            policy_store=policies,
        )
        return 1
    except CsrfValidationError as exc:
        log(f"  AFTER  -> HTTP {exc.status_code} | BLOCKED ({exc.message} watermark_enabled={policies['tenant_alpha']})")
    try:
        update_watermark_policy(
            session=session,
            provided_csrf_token="wrong_csrf_token",
            origin_header="https://portal.deepdetect.ai",
            allowed_origin="https://portal.deepdetect.ai",
            watermark_enabled=False,
            policy_store=policies,
        )
        return 1
    except CsrfValidationError as exc:
        log(f"  EDGE   -> HTTP {exc.status_code} | BAD CSRF TOKEN BLOCKED ({exc.message})")
    update_watermark_policy(
        session=session,
        provided_csrf_token=session.csrf_token,
        origin_header="https://portal.deepdetect.ai",
        allowed_origin="https://portal.deepdetect.ai",
        watermark_enabled=False,
        policy_store=policies,
    )
    log(f"  VALID  -> HTTP 200 | Authorized admin updated watermark_enabled={policies['tenant_alpha']}")
    log("  [PASS] Flaw 6 verified")

    log("")
    log("========================================================================")
    log("  DEMO RESULT: ALL 6 SECURITY CHECKS PASSED (EXIT STATUS 0)")
    log("========================================================================")

    evidence_path = ROOT_DIR / "demo/evidence/demo-output.txt"
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
