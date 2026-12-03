# Harvest Now, Decrypt Later (HNDL) Risk Matrix

Use this template to rank systems discovered in `cbom.json` and network probes.

## Scoring Guide

- **Retention (`L`):** `1` (<1 yr), `2` (1-5 yrs), `3` (5-15 yrs), `4` (15+ yrs / regulated / IP)
- **Exposure (`E`):** `1` (air-gapped), `2` (internal VPC), `3` (partner VPN), `4` (public internet)
- **Upgrade Effort (`U`):** `Low` (edge/TLS config), `Medium` (app refactor), `High` (HSM/firmware/hardware)
- **Priority Wave:** `L * E >= 9` -> Wave 1; `4-8` -> Wave 2; `< 4` or hardware-blocked -> Wave 3 / Isolate

| System / Endpoint | Current Primitive | Retention (L) | Exposure (E) | Score (LxE) | Upgrade Effort | Target CNSA 2.0 / PQC | Wave | Owner |
|---|---|---|---|---|---|---|---|---|
| `api.example.com` TLS | TLS 1.2 + ECDHE-RSA | 10 yrs (3) | Public (4) | 12 | Low | TLS 1.3 + `X25519MLKEM768` | Wave 1 | Platform |
| Backup Archive KMS | RSA-2048 wrap + AES-128 | 20 yrs (4) | Cloud storage (3) | 12 | Medium | `ML-KEM-1024` + `AES-256-GCM` | Wave 1 | Data/Sec |
| Auth Service JWT | `RS256` (RSA-2048) | 15 min (1) | Public (4) | 4 | Medium | `ML-DSA-87` via registry | Wave 2 | Identity |
| Edge Router Firmware | RSA-2048 signed | 10 yrs (3) | Network edge (4) | 12 | High | `LMS`/`XMSS` or isolate | Wave 3 | Infra |
