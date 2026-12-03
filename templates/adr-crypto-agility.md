# ADR-XXXX: Adopt Cryptographic Agility for CNSA 2.0 Transition

- **Status:** Proposed
- **Date:** YYYY-MM-DD
- **Owners:** Platform / AppSec / Service Team

## Context

The December 2, 2026 NSA advisory recommends immediate transition to CNSA 2.0 post-quantum cryptography due to quantum risk, Harvest Now Decrypt Later (HNDL) capture, and emerging AI-assisted cryptanalysis discoveries against classical primitives. Our current codebase hardcodes RSA/ECC/TLS 1.2 primitives directly at call sites.

## Decision

1. Centralize all cryptographic selection behind an `AlgorithmRegistry` / KMS policy layer rather than inline algorithm literals.
2. Version all encrypted payloads, wrapped keys, and signed artifacts with explicit `version`, `alg_id`, and `key_id` metadata.
3. Enforce TLS 1.3 with hybrid `X25519MLKEM768` (or `SecP384r1MLKEM1024`) at ingress/edge boundaries.
4. Upgrade symmetric encryption to `AES-256-GCM` and hashes to `SHA-384`/`SHA-512`.
5. Enforce a CI PR gate (`go run ./cmd/pqc scan . --fail-on high`, or `pqc scan . --fail-on high` when installed via `go install`) so no new classical hardcoded debt enters `main`.

## Consequences

- **Positive:** Algorithm swaps (for example, RSA/ECDSA -> hybrid -> ML-DSA-87) require configuration/profile rotation instead of multi-service rewrites.
- **Trade-off:** Dual-verification support must remain active during key-rotation windows; larger PQC signatures and TLS ClientHellos require staging validation.
- **Verification:** `go run ./cmd/pqc scan . --fail-on high` returns 0 findings on migrated paths and `go run ./cmd/pqc probe <staging-host>` (Go's native `crypto/tls` + `X25519MLKEM768`, zero OpenSSL dependency) confirms `X25519MLKEM768` and inspects leaf certificate algorithms.
