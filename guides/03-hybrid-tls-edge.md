# Guide 03: Hybrid TLS 1.3 at the Edge (X25519MLKEM768)

Enabling hybrid post-quantum key exchange at the network edge is the fastest way to defeat Harvest Now, Decrypt Later (HNDL) traffic capture without breaking classical clients. Hybrid mode combines a classical ECDH exchange (`X25519`) with NIST FIPS 203 (`ML-KEM-768` or `ML-KEM-1024`) inside TLS 1.3.

## Target Configurations

| Component | Recommended Setting | Reference |
|---|---|---|
| Protocol | `TLSv1.3` minimum (disable TLS 1.0/1.1; isolate TLS 1.2) | [examples/after/nginx-hybrid-tls.conf](../examples/after/nginx-hybrid-tls.conf) |
| Edge Hybrid Group | `X25519MLKEM768` (or `SecP384r1MLKEM1024` for CNSA 2.0) | RFC / IETF hybrid key exchange |
| Symmetric / Hash | `TLS_AES_256_GCM_SHA384` | CNSA 2.0 symmetric baseline |
| Go Server | `MinVersion: tls.VersionTLS13`, `tls.X25519MLKEM768` | [examples/after/tls_server.go](../examples/after/tls_server.go) |

## Rollout Checklist

1. **Upgrade runtime crypto stack:** Ensure OpenSSL 3.5+ (or 4.x), BoringSSL, Go 1.24+, or managed CDN/ALB support for `X25519MLKEM768`.
2. **Test MTU and middlebox tolerance:** Hybrid ClientHello packets are larger (~1.2 KB+) than classical handshakes; test corporate firewalls and older proxies in staging first.
3. **Verify live handshake deterministically:**

```bash
go run ./cmd/pqc probe your-staging-domain.example.com
```

Powered by Go's native `crypto/tls` + `X25519MLKEM768` (zero OpenSSL dependency), `pqc probe` confirms `Status: PASS (hybrid PQC active)`, `Key Exchange Group: X25519MLKEM768`, and leaf certificate signature/key algorithms (use `pqc probe` directly if installed via `go install`).

## AI-Assisted Prompt (Copy & Paste)

```text
You are a Staff Platform Engineer upgrading our ingress/TLS edge to TLS 1.3 with hybrid Post-Quantum key exchange (X25519MLKEM768 / SecP384r1MLKEM1024).

Review the edge configuration below (Nginx / Envoy / HAProxy / Ingress / Go / Terraform):
1. Identify TLS < 1.3 settings, static dhparam, weak AES-128 ciphers, or classical-only curves.
2. Propose the minimal diff to enable TLS 1.3 + X25519MLKEM768 with classical fallback (X25519) during transition.
3. Note minimum runtime versions required (OpenSSL 3.5+, Go 1.24+, Envoy, or CDN setting) and how to verify with `go run ./cmd/pqc probe` (or `pqc probe`).

[PASTE EDGE / INGRESS / SERVER CONFIG HERE]
```
