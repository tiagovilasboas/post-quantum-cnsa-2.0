---
name: pqc-crypto-agility
description: >
  Refactor hardcoded RSA, ECC, SHA-1, MD5, or AES-128 application cryptography into
  crypto-agile, versioned envelope and registry abstractions ready for ML-KEM-1024,
  ML-DSA-87, AES-256-GCM, and SHA-384/512.
---

# Application Crypto-Agility Refactoring

## Guardrails

- Never implement custom cryptographic math or unvetted PQC primitives.
- Respect `rules/crypto-agility-guard.md`.
- Preserve backward verification compatibility for existing stored data/tokens while issuing new artifacts under the active CNSA 2.0 profile.

## Workflow

1. **Locate hardcoded primitives** (or use `pqc scan` when installed via `go install`):
   ```bash
   go run ./cmd/pqc scan <app-path>
   ```
2. **Design the agility boundary:**
   - Introduce a central `AlgorithmRegistry` or KMS policy wrapper (see `examples/after/crypto_envelope.py`).
   - Attach `version`, `alg_id`, and `key_id` metadata to encrypted envelopes and signed payloads.
   - Immediately upgrade `SHA-1`/`MD5` to `SHA-384`/`SHA-512` and `AES-128` to `AES-256-GCM`.
   - Document the architectural decision using `templates/adr-crypto-agility.md`.
3. **Verify:**
   - Write or update unit tests proving dual-version verification and clean rotation.
   - Run `go run ./cmd/pqc scan <app-path> --fail-on high` and project tests.

See `guides/04-crypto-agility-code.md` for details.
