# Guide 06: 3-Wave Migration Roadmap & CI Regression Gate

Treat post-quantum transition as an iterative engineering program in three waves rather than a risky big-bang rewrite.

## Wave 1: Visibility, CI Gate, and Edge Hybrid TLS (Weeks 1 to 4)

- Generate baseline CycloneDX 1.6 CBOM (`go run ./cmd/pqc scan . --format cbom --out cbom.json`, or `pqc scan` when installed via `go install`).
- Enable the PR gate in your workflow with `uses: tiagovilasboas/post-quantum-cnsa-2.0@<commit-sha>` (`action.yml`; see [.github/workflows/pqc-gate-example.yml](../.github/workflows/pqc-gate-example.yml)) so developers and AI coding agents stop introducing new hardcoded RSA/ECC/TLS 1.2 debt.
- Enable TLS 1.3 + `X25519MLKEM768` on public ingress, CDNs, and API gateways; verify with `go run ./cmd/pqc probe` (Go native `crypto/tls` + `X25519MLKEM768`, zero OpenSSL dependency, plus leaf cert algorithm inspection).

## Wave 2: Crypto-Agility and Long-Retention Data (Months 2 to 6)

- Refactor high-HNDL-risk services to versioned envelopes (`AlgorithmRegistry` + `key_id`).
- Upgrade all symmetric encryption to `AES-256-GCM` and hashes to `SHA-384`/`SHA-512`.
- Re-encrypt high-retention archives and backups under PQC-protected key wrapping.

## Wave 3: PKI, Code Signing, Firmware, and Hardware Lifecycle (Months 6+)

- Transition internal CAs, mTLS, and JWT/code signing to `ML-DSA-87` (or hybrid certificates where required by interoperability).
- Upgrade firmware signing to `LMS`/`XMSS` (or `SLH-DSA`).
- Enforce CNSA 2.0 RFP clauses for all new hardware/SaaS procurement and isolate unpatchable legacy gear.

## AI-Assisted Prompt (Copy & Paste)

```text
You are a Staff Technical Program Manager creating an actionable 3-wave Post-Quantum Cryptography (CNSA 2.0) migration roadmap.

Inputs provided below:
- Our CycloneDX CBOM / scan summary
- Our HNDL risk matrix
- Our hardware/vendor constraints

Produce a phased roadmap (Wave 1: 0-30 days, Wave 2: 1-6 months, Wave 3: 6+ months) with:
- Concrete engineering deliverables and owners
- Verification criteria (deterministic scan / live TLS probe / ADR approval)
- Explicit rollback or hybrid-compatibility safeguards for each wave

[PASTE CBOM SUMMARY, HNDL MATRIX, AND VENDOR CONSTRAINTS HERE]
```
