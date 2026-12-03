---
name: pqc-vendor-hardware
description: >
  Assess firmware signing, hardware roots of trust, HSMs, and vendor dependencies against
  NSA CNSA 2.0 requirements, producing isolation plans for non-updatable gear and
  procurement RFP questionnaires.
---

# Firmware, Hardware Roots of Trust & Vendor Assessment

## Scope Boundary

Code edits cannot patch burned-in hardware roots of trust or third-party appliances. Treat this skill as an infrastructure governance and isolation workflow.

## Workflow

1. **Collect hardware, firmware, and vendor assets:** HSMs, TPMs, IoT/OT devices, network appliances, code/firmware signing pipelines, cloud KMS, and SaaS providers.
2. **Classify every asset into one of three buckets:**
   - **Firmware-updatable:** Schedule upgrade to `LMS`/`XMSS` (SP 800-208) or `ML-DSA-87` signing and hybrid TLS.
   - **Non-updatable legacy hardware:** Design compensating isolation (terminate PQC-hybrid TLS at an upstream proxy, segment VLAN/VPC) and mark for lifecycle replacement.
   - **External vendor / SaaS:** Generate targeted procurement checklist from `templates/vendor-cnsa-2.0-rfp.md`.
3. **Deliverable:** A structured hardware/vendor readiness table plus customized CNSA 2.0 RFP questions ready to send to suppliers.

See `guides/05-firmware-hardware-vendors.md`.
