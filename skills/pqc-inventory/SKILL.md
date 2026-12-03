---
name: pqc-inventory
description: >
  Discover quantum-vulnerable cryptography (RSA, ECC, DH, TLS < 1.3, SHA-1, AES-128)
  across codebases and live TLS endpoints, generate a CycloneDX 1.6 CBOM, and triage
  Harvest Now Decrypt Later (HNDL) risk aligned with NSA CNSA 2.0.
---

# PQC Inventory & HNDL Triage

## Workflow

1. **Run deterministic static discovery** (or use `pqc scan` when installed via `go install`):
   ```bash
   go run ./cmd/pqc scan <target> --format cbom --out cbom.json
   go run ./cmd/pqc scan <target> --format text
   ```
   For large polyglot repositories, also check if `cbomkit-theia` or `semgrep` is available locally to enrich AST coverage.
2. **Probe live endpoints (if hostnames are in scope):**
   ```bash
   go run ./cmd/pqc probe <host> --json
   ```
   Uses Go's native `crypto/tls` + `X25519MLKEM768` with zero OpenSSL dependency and also inspects leaf certificate signature/key algorithms.
3. **Triage Harvest Now, Decrypt Later (HNDL) risk:**
   Load `templates/hndl-risk-matrix.md` and score each discovered asset by Confidentiality Lifetime (`L`) x Exposure (`E`) x Upgrade Effort (`U`).
4. **Flag un-scannable gaps explicitly:** List HSMs, firmware signing, backups, and SaaS vendors that require manual owner verification.

## Output Contract

- Generated `cbom.json` (CycloneDX 1.6)
- Ranked HNDL table split into Wave 1 (Immediate), Wave 2 (Near-term), and Wave 3 (Hardware/Vendor)
- Explicit list of blind spots not visible in source code

See `guides/01-inventory-cbom.md` and `guides/02-hndl-risk-triage.md` for reference details.
