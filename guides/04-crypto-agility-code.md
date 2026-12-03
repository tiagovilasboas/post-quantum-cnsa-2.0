# Guide 04: Crypto-Agility in Application Code

The NSA advisory emphasizes that cryptographic agility is an architectural requirement: organizations must be able to swap algorithms as standards or threat intelligence evolve without rewriting business logic.

## Core Design Principles

1. **Never hardcode algorithms at call sites:** Business code should request a named profile (e.g., `cnsa2-envelope-v2`) from a central registry or KMS, never `rsa.GenerateKey(2048)` inline.
2. **Version every ciphertext and signature envelope:** Store `version`, `alg_id`, and `key_id` alongside payloads so old and new algorithms can coexist during multi-month rotations.
3. **Use vetted libraries only:** Never write custom lattice/hash-based math. Use OpenSSL 3.5+, Go `crypto/mlkem`, `liboqs`, or cloud KMS APIs.
4. **Upgrade symmetric and hash primitives now:** Move `AES-128` -> `AES-256-GCM` and `SHA-1`/`MD5` -> `SHA-384`/`SHA-512` immediately. These are already CNSA 2.0 compliant.

See a working before/after comparison:
- Before: [examples/before/token_signer.py](../examples/before/token_signer.py)
- After: [examples/after/crypto_envelope.py](../examples/after/crypto_envelope.py)

## AI-Assisted Prompt (Copy & Paste)

```text
You are a Senior Staff Backend Engineer refactoring classical hardcoded cryptography into a crypto-agile abstraction aligned with CNSA 2.0.

Constraints:
- Do NOT implement any custom cryptographic math. Use standard library or audited KMS/crypto APIs only.
- Introduce a versioned envelope/registry pattern carrying `alg_id`, `key_id`, and `version`.
- Upgrade any SHA-1/MD5 to SHA-384/SHA-512 and AES-128 to AES-256-GCM.
- Keep backward verification compatibility for existing stored tokens/data while issuing new artifacts under the active profile.
- Write unit tests proving dual-version verification and rotation.

[PASTE APPLICATION CRYPTO MODULE HERE]
```
