# SAST & Static Security Audit Report — DeepDetect AI (Case Study 8)

## 1. Executive Summary
This repository uses **two layers** of static assurance alongside automated runtime verification:

1. **Executed Zero-Dependency AST Static Audit (`sast/run_static_audit.py` → `sast/ast-static-audit.json`)**:
   - Actually executed in Python 3.10+ stdlib with zero external dependencies.
   - **Hardened `src/` modules (7 files incl. `__init__.py`)**: **0 findings**.
   - **Intentional `demo/vulnerable_baseline.py` fixture**: **5 intentional BEFORE findings** detected and triaged (see Section 2).
2. **External Scanner Integration (`Semgrep` / `Gitleaks` + GitHub Actions CI)**:
   - `sast/semgrep-report.json` and `sast/gitleaks-report.json` are explicitly labeled as **triage summary records** (`"raw_scanner_export": false`), because external binaries (`semgrep`, `gitleaks`) were not installed in the sandbox packaging environment.
   - Reproducible commands (Section 4) and `.github/workflows/security-audit.yml` are included so raw scanner exports can be generated on any workstation or GitHub runner.

## 2. Finding Triage & False-Positive / Baseline Filtering
| Target Path | Rule / Category | CWE | Classification | Disposition |
| :--- | :--- | :--- | :--- | :--- |
| `src/*.py` | All AST rules (pickle, SQLi, shell, secret, JWT) | — | Clean | **0 findings** |
| `demo/vulnerable_baseline.py` | `AST-CWE-798-HARDCODED-SECRET` (`HARDCODED_JWT_SECRET`) | CWE-798 | True Positive (Intentional Fixture) | Retained strictly in `demo/` for BEFORE testing; removed in `src/auth_jwt.py` |
| `demo/vulnerable_baseline.py` | `AST-CWE-502-PICKLE` (`pickle.loads`) | CWE-502 | True Positive (Intentional Fixture) | Retained strictly in `demo/`; replaced by `.safetensors` parser in `src/model_loader.py` |
| `demo/vulnerable_baseline.py` | `AST-CWE-89-DYNAMIC-SQL` (`f"SELECT ..."`) | CWE-89 | True Positive (Intentional Fixture) | Retained strictly in `demo/`; replaced by parameterized `?` query + `LIKE` escaping in `src/media_search.py` |
| `demo/vulnerable_baseline.py` | `AST-CWE-78-FFMPEG-CMDSTR` (`f"ffmpeg -i ..."`) | CWE-78 | True Positive (Intentional Fixture) | Retained strictly in `demo/`; replaced by `subprocess.run(..., shell=False)` + SSRF IP filter in `src/url_fetcher.py` |
| `demo/vulnerable_baseline.py` | `AST-CWE-347-UNVERIFIED-JWT` (`vuln_verify_jwt`) | CWE-347 | True Positive (Intentional Fixture) | Retained strictly in `demo/`; replaced by allowlist + HMAC-SHA256 verification in `src/auth_jwt.py` |

## 3. Known Limitations of Static Analysis
Static tools cannot reliably verify cross-tenant authorization logic or browser-level anti-CSRF flows. Therefore:
- **Flaw 2 — BOLA (`src/forensics_service.py`, CWE-639)** is verified dynamically via cross-tenant report `9103` → HTTP `404` tests in `demo/run_verification.py`.
- **Flaw 6 — CSRF (`src/watermark_settings.py`, CWE-352)** is verified dynamically via untrusted `Origin` and invalid `X-CSRF-Token` → HTTP `403` tests in `demo/run_verification.py`.
- **Flaw 1 Lab Simulation Note**: `MaliciousPickleDemo` in `demo/run_verification.py` uses a harmless `str` `__reduce__` payload rather than executing destructive OS commands.
- **Flaw 5 Algorithm Note**: `src/auth_jwt.py` enforces `HS256` with a >=32-byte runtime environment secret for zero-dependency lab portability; production deployments should migrate to asymmetric `RS256` or `EdDSA` with KMS/Vault key rotation.

## 4. Reproducing Raw Scanner Outputs Locally
```bash
# 1. Built-in AST static audit (zero dependencies)
python sast/run_static_audit.py

# 2. Semgrep raw JSON export (optional install)
pip install semgrep
semgrep --config p/security-audit --json -o sast/semgrep-raw-export.json src demo

# 3. Gitleaks raw JSON export (requires gitleaks binary)
gitleaks detect --source . --no-git --report-format json --report-path sast/gitleaks-raw-export.json
```
