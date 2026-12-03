# Guide 02: Harvest Now, Decrypt Later (HNDL) Risk Triage

Even without a cryptanalytically relevant quantum computer today, adversaries can capture encrypted traffic or backups now and decrypt them years later ("Harvest Now, Decrypt Later"). In addition, the December 2026 NSA advisory highlighted private disclosures from Frontier AI companies showing that advanced AI capabilities are uncovering new weaknesses in certain classical cryptographic systems currently in use.

## The HNDL Scoring Formula

Prioritize migration by scoring each asset from `templates/hndl-risk-matrix.md`:

- **Confidentiality lifetime (`L`):** How many years must the data remain secret? (e.g., 1 year, 5 years, 10+ years, 25+ years)
- **Exposure surface (`E`):** Public internet traffic or shared network (High), internal VPC (Medium), air-gapped (Low)
- **Upgrade difficulty (`U`):** Software config change (Low), application refactor (Medium), hardware/firmware replacement (High)

Any system where `Data Confidentiality Lifetime + Migration Time > Expected Cryptographic Safety Window` is an **immediate Wave 1 priority**.

## Priority Order by Risk Class

1. **Critical:** Public TLS endpoints carrying sensitive data with long secrecy lifetimes (health, finance, PII, intellectual property, defense/government).
2. **High:** Long-lived encrypted backups, database exports, VPN tunnels, and firmware/software update signing keys (because replacing a compromised root of trust in deployed hardware is slow).
3. **Medium:** Short-lived session tokens (JWTs with 15-minute TTL), internal mTLS inside isolated networks, and ephemeral cache encryption.

## AI-Assisted Prompt (Copy & Paste)

```text
Act as a Security Architect performing a Harvest Now, Decrypt Later (HNDL) triage for our CNSA 2.0 migration.

Using the inventory below, score each system using:
- Confidentiality lifetime (years data must stay secret)
- Exposure surface (internet-facing vs internal)
- Upgrade complexity (config vs code vs hardware/firmware)

Output a prioritized Markdown table split into:
- Wave 1 (Immediate: public TLS & long-retention data)
- Wave 2 (Near-term: application crypto-agility & signing)
- Wave 3 (Long-lead: firmware, HSMs, hardware isolation)

For any legacy system that cannot be patched soon, propose compensating isolation controls.

[PASTE SYSTEM INVENTORY AND DATA RETENTION TIMES HERE]
```
