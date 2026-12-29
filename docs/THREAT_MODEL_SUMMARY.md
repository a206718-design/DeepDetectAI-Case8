# Threat Model & Standards Mapping Summary — DeepDetect AI (Case Study 8)

## 1. System Overview & Four Trust Boundaries
DeepDetect AI is a multi-tenant deepfake forensics platform exposing model uploads, remote video frame extraction (FFmpeg), tenant-scoped forensic reporting, media search, and watermarking policy controls.

- **TB-1 (External Client → API Gateway)**: Untrusted HTTP requests, uploaded ML model files, search queries, and remote media URLs.
- **TB-2 (API Gateway → Python Microservices)**: Authentication/JWT verification, role validation, Origin/CSRF enforcement.
- **TB-3 (Microservices → Tenant-Scoped Database)**: Object-level authorization (`tenant_id` + `owner_user_id`) and parameterized SQL queries.
- **TB-4 (Media Worker → Outbound Internet / Cloud IMDS)**: Egress SSRF filtering (blocking RFC 1918, loopback, link-local `169.254.169.254`, IPv4-mapped IPv6) and `shell=False` subprocess execution.

## 2. STRIDE, Root Cause & Remediation Matrix
| # | Flaw | STRIDE | Severity | Root Cause | CWE | OWASP Top 10 (2021) | Seven Pernicious Kingdoms | Hardened Module | Lab Check |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Unsafe Pickle Model Deserialization | T, E, I | Critical | Missing format allowlist; unsafe object deserialization | CWE-502 | A08: Software & Data Integrity Failures | Input Validation & Representation | `src/model_loader.py` | HTTP `415` blocked; valid `.safetensors` → `200` |
| 2 | Broken Object Level Authorization (BOLA) | I, E | High | Missing object-level tenant/owner authorization check | CWE-639 | A01: Broken Access Control | Security Features | `src/forensics_service.py` | Report `9103` → HTTP `404`; own `9102` → `200` |
| 3 | Dynamic SQL Injection in Media Search | I, T | High | Unparameterized SQL string concatenation | CWE-89 | A03: Injection | Input Validation & Representation | `src/media_search.py` | `' OR '1'='1` → `0` rows; valid query → `1` row |
| 4 | Command Injection & Cloud Metadata SSRF | T, I, E | High | Raw shell command string + unfiltered outbound URL | CWE-78 / CWE-918 | A03: Injection / A10: SSRF | Input Validation & Representation | `src/url_fetcher.py` | IMDS/shell & private DNS → HTTP `400`; HTTPS public → `shell=False` |
| 5 | Broken JWT Verification & Hardcoded Secret | S, E, I | Critical | Plaintext secret in source; accepts `alg: 'none'` | CWE-347 / CWE-798 | A02: Cryptographic Failures / A07: Identification & Auth | Security Features / Code Quality | `src/auth_jwt.py` | Forged `alg: 'none'` & tampered → HTTP `401`; valid `HS256` → `200` |
| 6 | Watermark Settings CSRF | T, S | Medium-High | Ambient cookie trust without Origin or CSRF token check | CWE-352 | A01: Broken Access Control | Security Features | `src/watermark_settings.py` | Untrusted Origin & bad token → HTTP `403`; admin → `200` |
