# Post-Quantum & CNSA 2.0 Agent Instructions

This repository is a deterministic-first harness for migrating codebases and infrastructure to NSA CNSA 2.0 and NIST Post-Quantum Cryptography (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA).

## Core Operating Rules

1. **Deterministic Sensors First:** Never inventory cryptography by reading files blindly when a deterministic sensor exists. Always run `go run ./cmd/pqc scan` and `go run ./cmd/pqc probe` (or `pqc scan` / `pqc probe` when installed via `go install`) first and cite their exact output.
2. **Never Roll Your Own Crypto:** Never write custom ML-KEM, ML-DSA, SLH-DSA, RSA, ECC, or AES math. Use vetted standard libraries (OpenSSL 3.5+, Go `crypto/mlkem`, `liboqs`, cloud KMS).
3. **Fail-Closed Crypto Guardrail:** Follow `rules/crypto-agility-guard.md`. Do not introduce hardcoded RSA, ECC/ECDH-only, DH, DSA, SHA-1, MD5, AES-128, or TLS < 1.3 in new or modified code.
4. **Honest Scope Boundary:** Separate software/config work (inventory, CBOM, hybrid TLS 1.3, crypto-agility refactors) from hardware/procurement work (HSM firmware, bootloader roots of trust, vendor SLAs). Never claim an HSM or firmware migration is complete from code edits alone.

## Quick Commands

```bash
# Scan target repo and emit CycloneDX 1.6 CBOM (or `pqc scan` when installed via `go install`)
go run ./cmd/pqc scan <target> --format cbom --out cbom.json

# Run CI-style gate
go run ./cmd/pqc scan <target> --fail-on high

# Probe live TLS 1.3 hybrid group (X25519MLKEM768) & leaf cert via Go native crypto/tls (zero OpenSSL dependency)
go run ./cmd/pqc probe <host>

# Validate skills frontmatter and run repository checks
go run ./cmd/pqc validate
make check
```

## Available Skills

- `skills/pqc-inventory/SKILL.md`: Generate CBOM + HNDL risk triage.
- `skills/pqc-edge-tls/SKILL.md`: Upgrade ingress/TLS to TLS 1.3 + `X25519MLKEM768` and verify live.
- `skills/pqc-crypto-agility/SKILL.md`: Refactor hardcoded crypto into versioned envelopes/registries.
- `skills/pqc-vendor-hardware/SKILL.md`: Classify hardware/firmware constraints and generate vendor CNSA 2.0 RFPs.
- `skills/pqc-migration-roadmap/SKILL.md`: Build a 3-wave migration plan and enable PR gates.
