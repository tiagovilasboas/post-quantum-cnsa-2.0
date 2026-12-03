---
name: crypto-agility-guard
description: Always-on guardrail preventing coding agents from introducing quantum-vulnerable hardcoded cryptography or custom cryptographic math.
inclusion: always
---

# Crypto-Agility Guardrail (CNSA 2.0)

When generating, reviewing, or refactoring code or infrastructure configs:

1. **No hardcoded quantum-vulnerable primitives:** Do not introduce `RSA-1024/2048/4096`, `RS256/384/512`, `ECDSA/ECDH`-only (`ES256`, `P-256`, `X25519` without ML-KEM hybrid), `DH`/`DSA`, `SHA-1`, `MD5`, `AES-128`, or `TLS <= 1.2` in new code.
2. **Enforce CNSA 2.0 defaults:**
   - Symmetric encryption: `AES-256-GCM`
   - Hashing: `SHA-384` or `SHA-512`
   - Transport: `TLS 1.3` with `X25519MLKEM768` (or `SecP384r1MLKEM1024`)
   - Key establishment target: `ML-KEM-1024` (FIPS 203)
   - Signatures target: `ML-DSA-87` (FIPS 204); `LMS`/`XMSS` (SP 800-208) or `SLH-DSA` (FIPS 205) for firmware
3. **Require versioned agility:** New crypto wrappers must carry explicit `version`, `alg_id`, and `key_id` metadata behind a registry or KMS boundary.
4. **Never implement cryptographic primitives manually:** Only call vetted standard libraries or audited KMS/HSM APIs.
5. **Verify before claiming done:** Run `go run ./cmd/pqc scan <modified-path> --fail-on high` (or `pqc scan <modified-path> --fail-on high` when installed via `go install`) before reporting completion.
