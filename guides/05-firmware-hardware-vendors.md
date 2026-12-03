# Guide 05: Firmware, Hardware Roots of Trust, and Vendors

A critical warning in the December 2026 NSA advisory targets **firmware and hardware**: migrating network protocols is insufficient if the underlying device still verifies firmware or boot images using classical signatures that cannot be updated.

## What Code Scanners Cannot Fix

- Hardware Security Modules (HSMs) without firmware support for FIPS 203 (`ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), or NIST SP 800-208 (`LMS`/`XMSS`)
- Embedded IoT, OT/ICS, routers, firewalls, and appliances with burned-in RSA/ECC root keys
- Cloud KMS, SaaS identity providers (SSO/OIDC), and third-party payment or PKI vendors

## Concrete Actions

1. **Separate updatable vs. non-updatable hardware:**
   - **Updatable:** Schedule firmware/OS upgrades supporting LMS/XMSS or ML-DSA verification and hybrid TLS.
   - **Non-updatable:** Classify as legacy end-of-support risk, place behind compensating network isolation (PQC-capable reverse proxy/VPN wrapper), and budget hardware replacement.
2. **Enforce PQC in procurement:** Insert mandatory CNSA 2.0 compliance and roadmap questions into every RFP, renewal, and security questionnaire using [templates/vendor-cnsa-2.0-rfp.md](../templates/vendor-cnsa-2.0-rfp.md).

## AI-Assisted Prompt (Copy & Paste)

```text
You are a Security Governance and Infrastructure Lead reviewing our hardware, firmware, and vendor dependencies for NSA CNSA 2.0 readiness.

Given the list of hardware appliances, HSMs, firmware signing pipelines, and SaaS vendors below:
1. Classify each item as: (a) Updatable via software/firmware, (b) Needs hardware replacement, or (c) External vendor dependency.
2. Recommend compensating network isolation controls for any legacy hardware that cannot be upgraded in the next 12 months.
3. Draft targeted CNSA 2.0 vendor compliance questions covering ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware signing, and crypto-agility SLAs.

[PASTE HARDWARE / HSM / VENDOR LIST HERE]
```
