---
name: pqc-edge-tls
description: >
  Configure and verify TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768 or
  SecP384r1MLKEM1024) on Nginx, Go, Envoy, or edge proxies to mitigate Harvest Now
  Decrypt Later traffic capture.
---

# Hybrid PQC TLS 1.3 at the Edge

## Workflow

1. **Inspect existing edge config and live endpoint baseline** (use `pqc scan` / `pqc probe` if installed via `go install`):
   ```bash
   go run ./cmd/pqc scan <edge-config-path>
   go run ./cmd/pqc probe <host>
   ```
   `pqc probe` uses Go's native `crypto/tls` + `X25519MLKEM768` with zero OpenSSL dependency and also inspects leaf certificate signature/key algorithms.
2. **Apply minimal TLS 1.3 + hybrid PQC changes:**
   - Enforce minimum `TLSv1.3` (remove TLS 1.0/1.1 and isolate legacy TLS 1.2).
   - Enable hybrid KEM preference `X25519MLKEM768` (or `SecP384r1MLKEM1024` for strict CNSA 2.0) with `X25519` fallback.
   - Enforce `TLS_AES_256_GCM_SHA384` where configurable.
   - Use `examples/after/nginx-hybrid-tls.conf` and `examples/after/tls_server.go` as reference patterns.
3. **Verify static and live behavior:**
   - Re-run `go run ./cmd/pqc scan <edge-config-path> --fail-on high` (must pass with 0 findings).
   - Run `go run ./cmd/pqc probe <staging-host>` and confirm `pqc_hybrid_negotiated: true` plus leaf certificate signature/key algorithms.
   - Remind the user to check MTU/middlebox compatibility in staging before production cutover.

See `guides/03-hybrid-tls-edge.md` for runtime version prerequisites.
