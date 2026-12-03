---
name: pqc-migration-roadmap
description: >
  Convert a CBOM inventory, HNDL risk score, and hardware constraints into an executable
  3-wave CNSA 2.0 migration plan and install a CI pull-request regression gate.
---

# 3-Wave PQC Migration Roadmap & CI Gate

## Workflow

1. **Gather baseline evidence:**
   - Run `go run ./cmd/pqc scan <repo> --format cbom --out cbom.json` (or `pqc scan` when installed via `go install`) if not already generated.
   - Incorporate `templates/hndl-risk-matrix.md` and any hardware/vendor constraints.
2. **Build the 3-Wave Plan (following `guides/06-migration-roadmap.md`):**
   - **Wave 1 (Weeks 1-4):** CBOM baseline, PR regression gate, public TLS 1.3 + `X25519MLKEM768`.
   - **Wave 2 (Months 2-6):** Crypto-agility envelopes, `AES-256-GCM` / `SHA-384+`, re-encryption of long-retention archives.
   - **Wave 3 (Months 6+):** PKI / `ML-DSA-87`, `LMS`/`XMSS` firmware signing, vendor RFP enforcement, legacy isolation.
3. **Install the CI PR Gate:**
   - Wire the composite GitHub Action (`action.yml`) via `uses: tiagovilasboas/post-quantum-cnsa-2.0@<commit-sha>` (see `.github/workflows/pqc-gate-example.yml`) so PRs fail if new high/critical quantum-vulnerable primitives are introduced without documented exception (`# pqc-scan: ignore`).
   - Verify every wave includes an objective sensor check (`go run ./cmd/pqc scan` or `go run ./cmd/pqc probe`, which uses Go native `crypto/tls` + `X25519MLKEM768` with zero OpenSSL dependency and inspects leaf certificate algorithms) as its definition of done.
