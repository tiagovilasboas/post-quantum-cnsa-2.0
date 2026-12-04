# post-quantum-cnsa-2.0

**English** · [Português (Brasil)](README.pt-BR.md)

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/cover/cover-phone-dark.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/cover/cover-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/art/cover/cover-phone-light.webp">
  <img src="docs/art/cover/cover-light.webp" width="1280" alt="Copperplate engraving: on a steel rail, a terracotta quantum laser beam from a cryogenic chandelier shatters a classical clockwork padlock on the left and is stopped dead in a terracotta starburst against a faceted crystalline lattice shield on the right, leaving the vault plate behind untouched.">
</picture>

> AI-assisted playbooks, Agentic AI skills, and a zero-dependency Go CLI (`pqc`) to migrate from RSA/ECC to NSA CNSA 2.0 and NIST Post-Quantum Cryptography (ML-KEM, ML-DSA, FIPS 203/204/205).

[Quickstart](#how-do-i-start-in-60-seconds) | [Reference Table](#what-replaces-classical-cryptography) | [Catches](#what-do-the-sensors-catch) | [Guides](#which-guide-do-i-need) | [Agent Skills](#how-do-ai-agents-and-teams-use-this) | [Guardrails](#guardrails) | [Sources](#primary-sources)

## What replaces classical cryptography?

| Domain | Legacy / Vulnerable | Target: CNSA 2.0 / NIST PQC | Standard |
|---|---|---|---|
| Key Exchange & TLS | RSA, ECDH, DH, TLS 1.2 | `X25519MLKEM768` hybrid, `ML-KEM-1024` | NIST FIPS 203 |
| Digital Signatures | RSA, ECDSA, Ed25519, DSA | `ML-DSA-87`, `SLH-DSA` | NIST FIPS 204 / 205 |
| Firmware & Boot | RSA / ECDSA code signing | `LMS`, `XMSS`, `ML-DSA-87` | NIST SP 800-208 |
| Symmetric & Hash | AES-128, SHA-1, MD5 | `AES-256`, `SHA-384`, `SHA-512` | NSA CNSA 2.0 |

`go run ./cmd/pqc scan examples/before --fail-on high` exits with code 1:

```text
PQC/CNSA 2.0 Scan: 13 finding(s) in examples/before
Summary: critical=3, high=9, medium=1

[CRITICAL] PQC-TLS-001 nginx-legacy.conf:8 (TLS-1.2-or-older) -> TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024
  code: ssl_protocols TLSv1.2;
[CRITICAL] PQC-TLS-001 terraform-alb.tf:5 (TLS-1.2-or-older) -> TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024
  code: ssl_policy        = "ELBSecurityPolicy-TLS-1-2-2017-01"
[HIGH] PQC-RSA-001 token_signer.py:6 (RSA) -> ML-KEM-1024 (FIPS 203) for key exchange; ML-DSA-87 (FIPS 204) for signatures
  code: JWT_ALG = "RS256"
```

`go run ./cmd/pqc probe cloudflare.com` probes hybrid post-quantum TLS natively via Go `crypto/tls` (zero OpenSSL CLI required):

```text
Target: cloudflare.com:443
TLS Version: TLSv1.3
Cipher Suite: TLS_AES_128_GCM_SHA256 (cnsa_2_0=false)
Key Exchange Group: X25519MLKEM768 (pqc_kex=true)
Leaf Certificate: ECDSA-SHA256 / ECDSA P-256 (quantum_safe=false)
Status: PASS (hybrid PQC active)
```

## Why a deterministic Go sensor?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/v-deterministic-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/v-deterministic-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/v-deterministic-phone-light.svg">
  <img src="docs/art/v-deterministic-light.svg" width="1280" alt="Copperplate engraving of a stamping press: two identical codebase sheets enter the PQC Sensor press one at a time and each leaves with the same terracotta GATE seal, proving identical CBOM output and exit code with zero LLM drift.">
</picture>

On December 2, 2026, the NSA advised immediate acceleration to CNSA 2.0 post-quantum cryptography due to future quantum attacks on RSA/ECC, active **Harvest Now, Decrypt Later** (HNDL) traffic capture, and private disclosures from **Frontier AI** companies showing advanced AI finding new weaknesses in classical cryptography in use.

LLM coding agents also tend to generate hardcoded `RSA-2048` or `ECDSA` by default. Our Go standard-library engine ([cmd/pqc](cmd/pqc/main.go)) discovers every code, IaC, and live TLS gap with zero external dependencies and zero LLM drift, emitting **CycloneDX 1.6 CBOM** and **SARIF 2.1.0**.

## How do I start in 60 seconds?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/v-quickstart-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/v-quickstart-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/v-quickstart-phone-light.svg">
  <img src="docs/art/v-quickstart-light.svg" width="1280" alt="Engraved stone tablet showing the command go run ./cmd/pqc scan examples/before --fail-on high, three real findings lines, and the terracotta EXIT 1 verdict blocked by the PQC gate.">
</picture>

**Run or install with Go 1.25+** (zero third-party dependencies):

```bash
go install github.com/tiagovilasboas/post-quantum-cnsa-2.0/cmd/pqc@main

pqc scan . --format cbom --out cbom.json
pqc scan . --fail-on high
pqc probe cloudflare.com
```

Or run directly from a local clone:

```bash
git clone https://github.com/tiagovilasboas/post-quantum-cnsa-2.0.git
cd post-quantum-cnsa-2.0
go run ./cmd/pqc scan examples/before --fail-on high
go run ./cmd/pqc probe cloudflare.com
make check
```

**GitHub Action (3-line PR Gate + CycloneDX CBOM + SARIF):** see [action.yml](action.yml) and [.github/workflows/pqc-gate-example.yml](.github/workflows/pqc-gate-example.yml):

```yaml
- uses: tiagovilasboas/post-quantum-cnsa-2.0@<commit-sha>
  with:
    fail-on: high
```

## What do the sensors catch?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/v-catches-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/v-catches-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/v-catches-phone-light.svg">
  <img src="docs/art/v-catches-light.svg" width="1280" alt="Engraving of a magnifying glass over legacy code and config lines, highlighting ssl_protocols TLSv1.2 in terracotta as CRITICAL, beside the six CNSA 2.0 rule families: RSA, ECC / X25519, TLS < 1.3, DH / DSA, SHA-1 / MD5, and AES-128.">
</picture>

- **Static scanner ([internal/rules](internal/rules/rules.go) & [internal/cbom](internal/cbom/cbom.go)):** CWE-tagged detection for `RSA` (`CWE-327`), `ECDSA`/`ECDH`/`X25519`-only (`CWE-327`), `DH`/`DSA` (`CWE-327`), `TLS < 1.3` across code, Nginx, and Terraform ALB/CDN policies (`CWE-757`), `SHA-1`/`MD5` (`CWE-328`), `AES-128`/`3DES`/`RC4` (`CWE-326`), and embedded PEM keys (`CWE-798`). Respects `.pqcignore` for fixtures/tests and outputs `text`, `json`, **CycloneDX 1.6** (`cbom`), or **SARIF 2.1.0** (`sarif`).
- **CBOM migration diff ([internal/cbom/diff.go](internal/cbom/diff.go)):** `pqc diff baseline.json current.json --fail-on-regression` compares two CycloneDX 1.6 inventories to track resolved vs. added findings sprint over sprint.
- **Native TLS prober ([internal/probe](internal/probe/probe.go)):** Dials TLS 1.2/1.3 using Go `crypto/tls` with `X25519MLKEM768` (`4588`), `SecP384r1MLKEM1024` (`4589`), `SecP256r1MLKEM768` (`4587`), and `MLKEM1024` (`514`), plus leaf certificate key/signature inspection.
- **Before/After lab ([examples/](examples/)):** Compares legacy Nginx, Terraform ALB, Go, and Python code ([before/](examples/before/)) against CNSA 2.0 crypto-agile patterns ([after/](examples/after/)).

## How do AI agents and teams use this?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/v-install-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/v-install-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/v-install-phone-light.svg">
  <img src="docs/art/v-install-light.svg" width="1280" alt="Engraving of a seal labelled skills/ pressing the same CNSA 2.0 mark onto six sheets: Claude Code, Codex, Cursor, Antigravity, AI Chat, and GitHub CI.">
</picture>

The repository supports **AI-assisted teams** (prompts + templates), **Agentic AI** (`AGENTS.md` + `SKILL.md` for Claude Code, Codex, Cursor, and Antigravity), and LLM indexing via [llms.txt](llms.txt).

| Skill | What the agent executes |
|---|---|
| [pqc-inventory](skills/pqc-inventory/SKILL.md) | Runs `pqc scan` + `pqc probe`, outputs CycloneDX 1.6 CBOM and HNDL waves |
| [pqc-edge-tls](skills/pqc-edge-tls/SKILL.md) | Migrates ingress configs to TLS 1.3 + `X25519MLKEM768` and verifies live |
| [pqc-crypto-agility](skills/pqc-crypto-agility/SKILL.md) | Extracts hardcoded crypto behind a versioned `AlgorithmRegistry` |
| [pqc-vendor-hardware](skills/pqc-vendor-hardware/SKILL.md) | Separates updatable firmware from legacy hardware isolation and builds RFPs |
| [pqc-migration-roadmap](skills/pqc-migration-roadmap/SKILL.md) | Generates a 3-wave roadmap and wires `action.yml` as a PR regression gate |

## Which guide do I need?

Every guide in [guides/](guides/) ends with a copy-pasteable prompt for ChatGPT, Claude, or Gemini.

| Guide | Focus | Template |
|---|---|---|
| [01: Inventory & CBOM](guides/01-inventory-cbom.md) | Code, IaC, and live TLS discovery | CycloneDX 1.6 output |
| [02: HNDL Risk Triage](guides/02-hndl-risk-triage.md) | Rank systems by secrecy lifetime and exposure | [HNDL Matrix](templates/hndl-risk-matrix.md) |
| [03: Hybrid TLS Edge](guides/03-hybrid-tls-edge.md) | TLS 1.3 + `X25519MLKEM768` on Nginx, ALB, and Go | [After examples](examples/after/) |
| [04: Crypto-Agility](guides/04-crypto-agility-code.md) | Versioned envelopes and algorithm registries | [ADR Template](templates/adr-crypto-agility.md) |
| [05: Firmware & Vendors](guides/05-firmware-hardware-vendors.md) | HSMs, hardware roots of trust, procurement | [Vendor RFP](templates/vendor-cnsa-2.0-rfp.md) |
| [06: Migration Roadmap](guides/06-migration-roadmap.md) | 3-wave rollout and GitHub Actions PR gate | [action.yml](action.yml) |

## Guardrails

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/v-guardrails-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/v-guardrails-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/v-guardrails-phone-light.svg">
  <img src="docs/art/v-guardrails-light.svg" width="1280" alt="Engraving of three classical fluted columns carrying one pediment: Sensors First, No Custom Crypto, and Honest Scope.">
</picture>

Always active in [rules/crypto-agility-guard.md](rules/crypto-agility-guard.md) and [AGENTS.md](AGENTS.md):

- **Sensors first:** Run `pqc scan` and `pqc probe` before proposing or editing cryptographic changes.
- **No custom crypto:** Never implement ML-KEM, ML-DSA, SLH-DSA, or symmetric primitives manually; use vetted standard libraries (`OpenSSL 3.5+`, Go `crypto/mlkem`, `liboqs`, or KMS).
- **Honest scope:** Keep software crypto-agility separate from hardware roots of trust, HSM firmware, and vendor procurement.

## What this repository does not do

- It does not implement cryptographic math (never deploy AI-generated custom crypto).
- It does not replace deep multi-language AST scanners (pair with `cbomkit-theia` or `Semgrep` for enterprise monorepos).
- It does not update HSM firmware or hardware roots of trust via code edits.
- It does not guarantee regulatory certification; validate production changes against your compliance framework.

## Primary Sources

- [NSA Press Release (Dec 2, 2026): Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NIST Post-Quantum Cryptography Standards (FIPS 203, 204, 205)](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CycloneDX 1.6 Specification (CBOM)](https://cyclonedx.org/specification/overview/)

Maintained by Tiago Vilas Boas under the [MIT License](LICENSE). Art system documented in [docs/art/README.md](docs/art/README.md). See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
