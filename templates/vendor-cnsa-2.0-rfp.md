# Vendor & Procurement CNSA 2.0 Readiness Questionnaire (RFP Template)

Include this section in hardware, HSM, cloud KMS, network appliance, and SaaS procurement or renewal reviews, aligned with the NSA CNSA 2.0 advisory.

## Mandatory Vendor Questions

1. **Algorithms & Standards Compliance**
   - Which NIST post-quantum standards are currently supported in GA (not roadmap-only): FIPS 203 (`ML-KEM-768` / `ML-KEM-1024`), FIPS 204 (`ML-DSA-87`), FIPS 205 (`SLH-DSA`), or NIST SP 800-208 (`LMS` / `XMSS`)?
   - Are `AES-256` and `SHA-384`/`SHA-512` enforced across all administrative and data planes?

2. **Hybrid Transport & Interoperability**
   - Does the product support TLS 1.3 with hybrid key exchange (`X25519MLKEM768` or `SecP384r1MLKEM1024`)?
   - What is the measured handshake latency and MTU impact?

3. **Firmware & Hardware Roots of Trust**
   - Are bootloaders and firmware updates verified using quantum-resistant signatures (`LMS`, `XMSS`, or `ML-DSA-87`)?
   - Can existing deployed hardware be upgraded to CNSA 2.0 via firmware alone, or is a hardware swap required? Provide exact SKU and EOL dates.

4. **Cryptographic Agility & Certification**
   - Can cryptographic algorithms and key sizes be rotated via configuration/policy without vendor code forks or downtime?
   - Provide current or planned FIPS 140-3 validation scope covering PQC modules.

5. **CBOM & Incident Disclosure**
   - Can you supply a machine-readable CycloneDX 1.6 CBOM for your product or service?
   - What is your SLA for notifying customers if a classical or PQC primitive in your stack is impacted by new cryptanalytic or AI-assisted discoveries?
