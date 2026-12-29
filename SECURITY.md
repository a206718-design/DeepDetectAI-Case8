# Security Policy

## Scope

This repository is an academic secure-programming project for DeepDetect AI (Case Study 8). It contains two kinds of code:

- `src/` — hardened reference modules demonstrating secure refactoring.
- `demo/vulnerable_baseline.py` — an **intentionally vulnerable** fixture used to compare BEFORE and AFTER behaviour.

The vulnerable baseline is for education only. Do not deploy it, expose it to a network, or run it against real accounts, media or infrastructure.

## Reporting a problem

If you find a security issue in the hardened reference modules, please contact the team privately through the contact details on the repository profile rather than opening a public issue containing exploit details. Include the affected file, a minimal reproduction and the expected behaviour.

The hardened modules are a course reference, not a production service. A production deployment would additionally require authentication integration, KMS-backed key management, rate limiting, centralized audit logging, a production database and independent penetration testing.

## Safe use

- Run the lab locally or in the provided network-disabled Docker sandbox.
- Use synthetic data only.
- Do not adapt `demo/vulnerable_baseline.py` into a live service.
- Do not upload real biometric data, identity documents or confidential forensic reports.
