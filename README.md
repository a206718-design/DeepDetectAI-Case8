# DeepDetect AI — Deepfake Forensics & Synthetic Media Authentication Platform

**TTTN 3133 — Secure Programming · Case Study 8 · Semester 2, Session 2026/2027**

![CI](https://github.com/a206718-design/DeepDetectAI-Case8/actions/workflows/security-audit.yml/badge.svg)
![Course](https://img.shields.io/badge/TTTN%203133-Secure%20Programming-1f4e79)
![Case Study](https://img.shields.io/badge/Case%20Study-DeepDetect%20AI-0f766e)
![Verification](https://img.shields.io/badge/verification-6%2F6%20checks%20passing-10b981)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab)
![License](https://img.shields.io/badge/license-MIT-green)

An enterprise cloud AI forensics platform for deepfake detection and synthetic media authentication — hardened against six exploitable security flaws, with a zero-dependency verification lab, AST/SAST audit, interactive single-file demo, threat model and project report.

**Team:** Yu Runhe (A206714) · Zhang Yudong (A206718) · Sun Xiaotian (A206719) · Subo Zihao (A206690)  
**Lab Instructor:** Ms Ayu

---

## Interactive Security Verification Demo

Open the standalone demo directly in a browser — no server or Python runtime needed:

```text
demo/interactive/DeepDetectAI_Case8_Interactive_Demo.html
```

**Live demo via GitHub Pages:** [a206718-design.github.io/DeepDetectAI-Case8](https://a206718-design.github.io/DeepDetectAI-Case8/)

The page runs six BEFORE/AFTER checks against synthetic data and mirrors the output of `demo/run_verification.py`. It is a browser-side companion to the Python lab, not a live production API.

![DeepDetect AI interactive security verification demo](docs/images/interactive-demo.png)

---

## What Is In This Repository

- **Hardened reference modules** in `src/` for the six flawed areas:
  - safe model loading — magic-byte/content validation and safetensors parsing
  - object-level authorization (BOLA/IDOR) — tenant and owner mediation
  - parameterized SQLite search — no dynamic SQL construction
  - URL validation — shell-free FFmpeg and private/loopback/link-local SSRF blocking
  - JWT verification — algorithm allowlist and environment-injected secret (HS256 lab; RS256/EdDSA production recommendation)
  - watermark settings — SameSite=Strict, Origin validation and constant-time CSRF tokens
- **Deliberately vulnerable baseline** in `demo/vulnerable_baseline.py` — **educational fixture only; never deploy it**
- **Automated verification harness** in `demo/run_verification.py` — BEFORE, AFTER, EDGE and VALID cases for all six flaws
- **Zero-dependency AST static audit** in `sast/run_static_audit.py`
- **GitHub Actions CI** in `.github/workflows/security-audit.yml`
- **Threat model and SAST documentation** in `docs/`
- **Completed project report** in Word and PDF, with evidence screenshots and Gantt chart

![Executed verification lab evidence](docs/images/verification-evidence.png)

---

## Six Vulnerabilities and Controls

| # | Vulnerability | CWE | Hardened control |
|---|---|---|---|
| 1 | Unsafe model upload / unsafe deserialization (RCE) | CWE-502 | Magic-byte check, reject pickle/opcode streams, safetensors-only parser, model size limits |
| 2 | Broken object-level authorization (BOLA/IDOR) | CWE-639 | Complete mediation using tenant and owner identity; cross-tenant access returns 404 |
| 3 | Dynamic SQL injection in media search | CWE-89 | Parameterized SQLite queries; LIKE wildcard escaping; strict field allowlist |
| 4 | Command injection and SSRF in URL fetcher | CWE-78 / CWE-918 | `shell=False` argv FFmpeg; scheme allowlist; private, loopback, link-local and metadata-IP blocking |
| 5 | Broken JWT verification and hardcoded secrets | CWE-347 / CWE-798 | Signature required; algorithm allowlist; no `alg=none`; secret from environment (HS256 lab, RS256/EdDSA production) |
| 6 | CSRF on watermark and policy settings | CWE-352 | SameSite=Strict cookies, Origin validation, constant-time `X-CSRF-Token` comparison and audit logging |

Full threat model, STRIDE matrix, OWASP/CWE mapping and evidence: [`docs/THREAT_MODEL_SUMMARY.md`](docs/THREAT_MODEL_SUMMARY.md), [`docs/SAST_AUDIT_REPORT.md`](docs/SAST_AUDIT_REPORT.md) and the project report.

---

## Quick Start

### Python verification lab (no external packages)

Requires **Python 3.10+** and only the standard library.

```bash
python run_demo.py
python sast/run_static_audit.py
```

Expected summary:

```text
DEMO RESULT: ALL 6 SECURITY CHECKS PASSED (EXIT STATUS 0)
Scanned 7 hardened src/ file(s): 0 finding(s)
Scanned 1 baseline demo/ file(s): 5 intentional finding(s)
```

### Windows one-click

```text
run_demo.bat
```

### Isolated Docker run

```bash
docker compose run --rm demo
```

The compose configuration uses `network_mode: none` and a read-only sandbox for the demo.

---

## Project Report

- [DeepDetectAI_Case8_Report.docx](docs/DeepDetectAI_Case8_Report.docx) — editable Word report
- [DeepDetectAI_Case8_Report.pdf](docs/DeepDetectAI_Case8_Report.pdf) — rendered PDF
- [Gantt chart](docs/images/gantt-chart.png)

The report covers the architecture, trust boundaries, STRIDE threat model, exploitation analysis of all six flaws, secure refactoring, SAST/secret scanning, validation and the six-week plan.

---

## Repository Structure

```text
DeepDetectAI-Case8/
├── .github/workflows/security-audit.yml
├── demo/
│   ├── vulnerable_baseline.py        # intentionally vulnerable BEFORE fixture
│   ├── run_verification.py           # six-flaw BEFORE/AFTER/EDGE/VALID harness
│   ├── evidence/demo-output.txt
│   └── interactive/
│       └── DeepDetectAI_Case8_Interactive_Demo.html
├── docs/
│   ├── DeepDetectAI_Case8_Report.docx
│   ├── DeepDetectAI_Case8_Report.pdf
│   ├── SAST_AUDIT_REPORT.md
│   ├── THREAT_MODEL_SUMMARY.md
│   └── images/
├── sast/
│   ├── run_static_audit.py
│   ├── ast-static-audit.json
│   ├── semgrep-report.json
│   └── gitleaks-report.json
├── src/
│   ├── model_loader.py
│   ├── forensics_service.py
│   ├── media_search.py
│   ├── url_fetcher.py
│   ├── auth_jwt.py
│   └── watermark_settings.py
├── Dockerfile
├── docker-compose.yml
├── run_demo.py
├── run_demo.bat
├── requirements.txt
├── LICENSE
├── SECURITY.md
└── README.md
```

---

## Security Notice

`demo/vulnerable_baseline.py` contains intentionally insecure code for security education. Do **not** deploy it or expose it on a network. The `src/` modules are reference implementations for a course project; a production deployment would still require authentication integration, KMS-backed key management, rate limiting, centralized audit logging and a production database.

If you find a problem in the hardened reference code, please follow [`SECURITY.md`](SECURITY.md) rather than opening a public issue with exploit details.

---

## Academic Integrity and AI Assistance

This repository was prepared for TTTN 3133 Secure Programming, Case Study 8. The group members named above are responsible for the final submission. Generative AI assistance was used to help structure the report, draft the hardened reference code and organise the verification harness; every member reviewed the technical content and can explain the implementation and results. The report includes a fuller AI usage disclosure.

---

**License:** MIT — see [LICENSE](LICENSE). The report text and course materials remain the work of the named team members.
