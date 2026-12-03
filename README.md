# post-quantum-cnsa-2.0

> AI-assisted playbooks, Agentic AI skills, and zero-dependency sensors to migrate from RSA/ECC to NSA CNSA 2.0 and NIST Post-Quantum Cryptography (ML-KEM, ML-DSA, FIPS 203/204/205).

[Portuguese (PT-BR)](README.pt-BR.md) | [Quickstart](#how-do-i-start-in-60-seconds) | [Reference Table](#what-replaces-classical-cryptography) | [Guides](#which-guide-do-i-need) | [Agent Skills](#how-do-ai-agents-use-this) | [Sensors](#what-do-the-sensors-check) | [Sources](#primary-sources)

```mermaid
flowchart LR
  Scan["Run CBOM and TLS sensors"] --> Triage["Score HNDL risk"]
  Triage --> Edge["Enable hybrid TLS 1.3"]
  Edge --> Code["Refactor for crypto agility"]
  Code --> Gate["Enforce PR gate and vendor RFP"]
```

## What replaces classical cryptography?

| Domain | Legacy / Vulnerable | Target: CNSA 2.0 / NIST PQC | Standard |
|---|---|---|---|
| Key Exchange & TLS | RSA, ECDH, DH, TLS 1.2 | `X25519MLKEM768` hybrid, `ML-KEM-1024` | NIST FIPS 203 |
| Digital Signatures | RSA, ECDSA, Ed25519, DSA | `ML-DSA-87`, `SLH-DSA` | NIST FIPS 204 / 205 |
| Firmware & Boot | RSA / ECDSA code signing | `LMS`, `XMSS`, `ML-DSA-87` | NIST SP 800-208 |
| Symmetric & Hash | AES-128, SHA-1, MD5 | `AES-256`, `SHA-384`, `SHA-512` | NSA CNSA 2.0 |

## How do I start in 60 seconds?

1. **Clone the repository** (requires Python 3; zero third-party packages):
   ```bash
   git clone https://github.com/tiagovilasboas/post-quantum-cnsa-2.0.git
   cd post-quantum-cnsa-2.0
   ```
2. **Scan a codebase and generate a CycloneDX 1.6 CBOM:**
   ```bash
   python3 sensors/scan.py examples/before --format cbom --out cbom.json
   ```
3. **Probe a live TLS endpoint for hybrid post-quantum negotiation:**
   ```bash
   python3 sensors/tls_probe.py cloudflare.com
   ```
4. **Pick your workflow:** copy prompts from [guides/](guides/) for AI-assisted chats, or load [skills/](skills/) and [AGENTS.md](AGENTS.md) into Claude Code, Codex, Cursor, or Antigravity.

## Why is this urgent now?

On December 2, 2026, the NSA advised immediate acceleration to CNSA 2.0 post-quantum cryptography. The warning highlights three converging risks: future quantum computers breaking RSA and ECC, active **Harvest Now, Decrypt Later** (HNDL) traffic capture today, and private disclosures from **Frontier AI** companies showing advanced AI discovering weaknesses in classical cryptography already in use.

LLM coding agents also tend to generate hardcoded `RSA-2048` or `ECDSA` by default unless constrained. This harness pairs deterministic sensors with agent guardrails so neither humans nor AI introduce new legacy debt.

## Which guide do I need?

Every guide in [guides/](guides/) ends with a copy-pasteable prompt for ChatGPT, Claude, or Gemini.

| Guide | Focus | Template |
|---|---|---|
| [01: Inventory & CBOM](guides/01-inventory-cbom.md) | Code, config, and live TLS discovery | CycloneDX 1.6 output |
| [02: HNDL Risk Triage](guides/02-hndl-risk-triage.md) | Rank systems by secrecy lifetime and exposure | [HNDL Matrix](templates/hndl-risk-matrix.md) |
| [03: Hybrid TLS Edge](guides/03-hybrid-tls-edge.md) | TLS 1.3 + `X25519MLKEM768` on Nginx and Go | [After examples](examples/after/) |
| [04: Crypto-Agility](guides/04-crypto-agility-code.md) | Versioned envelopes and algorithm registries | [ADR Template](templates/adr-crypto-agility.md) |
| [05: Firmware & Vendors](guides/05-firmware-hardware-vendors.md) | HSMs, hardware roots of trust, procurement | [Vendor RFP](templates/vendor-cnsa-2.0-rfp.md) |
| [06: Migration Roadmap](guides/06-migration-roadmap.md) | 3-wave rollout and GitHub Actions PR gate | [PR Gate Workflow](.github/workflows/pqc-gate-example.yml) |

## How do AI agents use this?

The repository follows the open `AGENTS.md` + `SKILL.md` standard and ships an always-on guardrail in [rules/crypto-agility-guard.md](rules/crypto-agility-guard.md).

| Skill | What the agent executes |
|---|---|
| [pqc-inventory](skills/pqc-inventory/SKILL.md) | Runs `scan.py` + `tls_probe.py`, outputs CycloneDX 1.6 CBOM and HNDL waves |
| [pqc-edge-tls](skills/pqc-edge-tls/SKILL.md) | Migrates ingress configs to TLS 1.3 + `X25519MLKEM768` and verifies live |
| [pqc-crypto-agility](skills/pqc-crypto-agility/SKILL.md) | Extracts hardcoded crypto behind a versioned `AlgorithmRegistry` |
| [pqc-vendor-hardware](skills/pqc-vendor-hardware/SKILL.md) | Separates updatable firmware from legacy hardware isolation and builds RFPs |
| [pqc-migration-roadmap](skills/pqc-migration-roadmap/SKILL.md) | Generates a 3-wave roadmap and wires the CI regression gate |

## What do the sensors check?

All tools in [sensors/](sensors/) use the Python 3 standard library (plus the local `openssl` binary for live probes).

- **Static scanner ([scan.py](sensors/scan.py)):** Detects `RSA`, `ECDSA`/`ECDH`/`X25519`-only, `DH`/`DSA`, `TLS < 1.3`, `SHA-1`/`MD5`, `AES-128`, and embedded PEM keys; emits `text`, `json`, `cbom` (CycloneDX 1.6), or `sarif` (2.1.0).
- **Live TLS prober ([tls_probe.py](sensors/tls_probe.py)):** Tests whether an endpoint negotiates `TLSv1.3` and hybrid groups such as `X25519MLKEM768` or `SecP384r1MLKEM1024`.
- **Before/After lab ([examples/](examples/)):** Compares legacy Nginx, Go, and Python code ([before/](examples/before/)) against CNSA 2.0 crypto-agile patterns ([after/](examples/after/)).

Run the local verification suite at any time:

```bash
make check
```

## What this repository does not do

- It does not implement cryptographic math (never deploy AI-generated custom crypto).
- It does not replace deep multi-language AST scanners (pair with `cbomkit-theia` or `Semgrep` for enterprise monorepos).
- It does not update HSM firmware or hardware roots of trust via code edits.
- It does not guarantee regulatory certification; validate production changes against your compliance framework.

## Primary Sources

- [NSA Press Release (Dec 2, 2026): Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NIST Post-Quantum Cryptography Standards (FIPS 203, 204, 205)](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CycloneDX 1.6 Specification (CBOM)](https://cyclonedx.org/specification/overview/)

Maintained by Tiago Vilas Boas under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
