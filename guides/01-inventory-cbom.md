# Guide 01: Cryptographic Inventory and CBOM (CycloneDX 1.6)

You cannot migrate cryptography you have not located. Following the December 2, 2026 NSA advisory ("Immediate Actions to Push Toward Post-Quantum"), the first step is producing a complete Cryptographic Bill of Materials (CBOM) covering source code, IaC, containers, certificates, and live TLS/SSH endpoints.

## Step 1: Run the Deterministic Scanner

Run the included zero-dependency Go CLI scanner to generate a CycloneDX 1.6 CBOM and SARIF report (or use `pqc scan` directly when installed via `go install`):

```bash
go run ./cmd/pqc scan /path/to/your/repo --format cbom --out cbom.json
go run ./cmd/pqc scan /path/to/your/repo --format sarif --out results.sarif
```

For deeper multi-language AST coverage in large polyglot repos, pair this with ecosystem scanners such as Linux Foundation PQCA `cbomkit` (`cbomkit-theia`), `Semgrep`, or `testssl.sh`.

## Step 2: Probe Live Network Endpoints

Code scans miss reverse proxies, CDNs, and load balancers. Probe your public and internal TLS endpoints:

```bash
go run ./cmd/pqc probe api.example.com --json
```

Using Go's native `crypto/tls` + `X25519MLKEM768` with zero OpenSSL dependency, this confirms whether `TLSv1.3` and a hybrid group (`X25519MLKEM768` or `SecP384r1MLKEM1024`) are negotiated today and inspects leaf certificate signature and key algorithms.

## Step 3: Capture Non-Code Crypto Assets

Include items static scanners do not see:

- HSMs, smartcards, TPMs, and hardware roots of trust
- Device firmware signing pipelines and bootloader verification keys
- Backup archives, database TDE keys, and long-retention object storage
- Third-party SaaS/API integrations and vendor VPN appliances

## AI-Assisted Prompt (Copy & Paste)

```text
You are a Principal AppSec Engineer preparing a Post-Quantum Cryptography (PQC) inventory aligned with NSA CNSA 2.0 and NIST FIPS 203/204/205.

Below is the CycloneDX 1.6 CBOM (or scan summary) from our repository and our live TLS probe output.
1. Group findings by cryptographic domain: (a) Transport/TLS, (b) Auth/JWT/API signing, (c) Data at rest/archives, (d) CI/CD and firmware signing.
2. Flag any false positives or test-only fixtures separately from production paths.
3. Identify what cannot be verified from source code alone (HSMs, SaaS vendors, hardware roots of trust) and list the exact owners/questions to verify each one.

[PASTE cbom.json OR pqc scan OUTPUT HERE]
```
