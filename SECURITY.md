# Security Policy

## Scope and Cryptographic Safety Warning

This repository provides migration guides, deterministic discovery sensors, and AI agent skills for transitioning from classical public-key cryptography to NSA CNSA 2.0 and NIST Post-Quantum Cryptography standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, NIST SP 800-208 LMS/XMSS).

**Never deploy unreviewed AI-generated custom cryptographic primitives in production.**

- Do not implement ML-KEM, ML-DSA, SLH-DSA, AES, or SHA math manually or via LLM-generated code.
- Always use vetted standard libraries or audited implementations (for example, OpenSSL 3.5+, Go `crypto/mlkem`, `liboqs`, BoringSSL, or validated hardware security modules).
- Treat sensor outputs (`scan.py`, `tls_probe.py`) as static and edge-handshake evidence, not a substitute for formal PKI audits, HSM firmware verification, or FIPS 140-3 validation.

## Reporting a Vulnerability

If you discover a security flaw in the sensors, workflows, or example code:

1. **Do not open a public GitHub issue** with exploit details or sensitive findings.
2. Report privately via GitHub Private Vulnerability Reporting on this repository or contact the maintainer (`Tiago Vilas Boas`) directly.
3. Include reproduction steps, affected file paths, and expected versus actual behavior.

Supported version: the `main` branch.
