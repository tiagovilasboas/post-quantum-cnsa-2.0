# post-quantum-cnsa-2.0

[English](README.md) · **Português (Brasil)**

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/cover/cover-phone-dark.webp">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/cover/cover-dark.webp">
  <source media="(max-width: 600px)" srcset="docs/art/cover/cover-phone-light.webp">
  <img src="docs/art/cover/cover-light.webp" width="1280" alt="Gravura em cobre: sobre um trilho de aco, um feixe quantico em terracota disparado por um lustre criogenico estilhaca um cadeado mecanico classico a esquerda e e barrado em um estouro terracota por um escudo cristalino facetado de reticulados a direita, mantendo o cofre atras intacto.">
</picture>

> Guias AI-assisted, skills Agentic AI e sensores sem dependencias externas para migrar de RSA/ECC para NSA CNSA 2.0 e criptografia pos-quantica do NIST (ML-KEM, ML-DSA, FIPS 203/204/205).

[Inicio em 60s](#como-comecar-em-60-segundos) | [Tabela de Migracao](#o-que-substitui-a-criptografia-classica) | [O que pega](#o-que-os-sensores-pegam) | [Guias](#qual-guia-usar) | [Skills](#como-agentes-e-times-usam-este-repo) | [Guardrails](#guardrails) | [Fontes](#fontes-primarias)

## O que substitui a criptografia classica?

| Dominio | Legado / Vulneravel | Alvo: CNSA 2.0 / NIST PQC | Padrao |
|---|---|---|---|
| Troca de Chaves e TLS | RSA, ECDH, DH, TLS 1.2 | `X25519MLKEM768` hibrido, `ML-KEM-1024` | NIST FIPS 203 |
| Assinaturas Digitais | RSA, ECDSA, Ed25519, DSA | `ML-DSA-87`, `SLH-DSA` | NIST FIPS 204 / 205 |
| Firmware e Boot | Assinatura RSA / ECDSA | `LMS`, `XMSS`, `ML-DSA-87` | NIST SP 800-208 |
| Simetrica e Hash | AES-128, SHA-1, MD5 | `AES-256`, `SHA-384`, `SHA-512` | NSA CNSA 2.0 |

`python3 sensors/scan.py examples/before --fail-on high` sai com codigo 1:

```text
PQC/CNSA 2.0 Scan: 12 finding(s) in examples/before
Summary: critical=2, high=9, medium=1

[CRITICAL] PQC-TLS-001 nginx-legacy.conf:8 (TLS-1.2-or-older) -> TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024
  code: ssl_protocols TLSv1.2;
[HIGH] PQC-RSA-001 token_signer.py:6 (RSA) -> ML-KEM-1024 (FIPS 203) for key exchange; ML-DSA-87 (FIPS 204) for signatures
  code: JWT_ALG = "RS256"
```

## Por que um sensor PQC deterministico?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/pt-BR/v-deterministic-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/pt-BR/v-deterministic-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/pt-BR/v-deterministic-phone-light.svg">
  <img src="docs/art/pt-BR/v-deterministic-light.svg" width="1280" alt="Gravura de uma prensa de selos: duas folhas de codigo identicas entram na prensa do sensor PQC, uma de cada vez, e cada uma sai com o mesmo selo GATE em terracota, provando CBOM e codigo de saida identicos sem deriva de LLM.">
</picture>

Em 2 de dezembro de 2026, a NSA recomendou acelerar imediatamente a transicao para o padrao CNSA 2.0 devido a ameaca quantica futura contra RSA/ECC, ataques ativos de **Harvest Now, Decrypt Later** (HNDL) e descobertas reportadas por empresas de **Frontier AI** sobre vulnerabilidades em criptografia classica em uso.

Agentes de codigo tambem tendem a gerar `RSA-2048` ou `ECDSA` hardcoded por padrao. Os sensores deterministicos ([scan.py](sensors/scan.py) e [tls_probe.py](sensors/tls_probe.py)) encontram todas as lacunas de forma reproduzivel e entregam CBOM CycloneDX 1.6 e SARIF 2.1.0 para humanos ou agentes.

## Como comecar em 60 segundos?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/pt-BR/v-quickstart-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/pt-BR/v-quickstart-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/pt-BR/v-quickstart-phone-light.svg">
  <img src="docs/art/pt-BR/v-quickstart-light.svg" width="1280" alt="Tabua de pedra gravada mostrando o comando python3 sensors/scan.py examples/before --fail-on high, tres linhas reais de achados e o veredito EXIT 1 em terracota bloqueado pelo gate PQC.">
</picture>

1. **Clone o repositorio** (usa apenas Python 3 padrao, sem pacotes externos):
   ```bash
   git clone https://github.com/tiagovilasboas/post-quantum-cnsa-2.0.git
   cd post-quantum-cnsa-2.0
   ```
2. **Gere um CBOM CycloneDX 1.6 e teste o gate de CI:**
   ```bash
   python3 sensors/scan.py examples/before --format cbom --out cbom.json
   python3 sensors/scan.py examples/before --fail-on high
   ```
3. **Teste um endpoint TLS real para troca de chaves pos-quantica hibrida:**
   ```bash
   python3 sensors/tls_probe.py cloudflare.com
   ```
4. **Rode a suite de verificacao local:**
   ```bash
   make check
   ```

## O que os sensores pegam?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/pt-BR/v-catches-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/pt-BR/v-catches-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/pt-BR/v-catches-phone-light.svg">
  <img src="docs/art/pt-BR/v-catches-light.svg" width="1280" alt="Gravura de uma lupa sobre linhas de codigo e configuracao legadas, destacando ssl_protocols TLSv1.2 em terracota como CRITICAL, ao lado das seis familias CNSA 2.0: RSA, ECC / X25519, TLS < 1.3, DH / DSA, SHA-1 / MD5 e AES-128.">
</picture>

- **Scanner estatico ([scan.py](sensors/scan.py)):** Detecta `RSA`, `ECDSA`/`ECDH`/`X25519` puro, `DH`/`DSA`, `TLS < 1.3`, `SHA-1`/`MD5`, `AES-128` e chaves PEM privadas; gera `text`, `json`, `cbom` (CycloneDX 1.6) ou `sarif` (2.1.0).
- **Probe TLS ([tls_probe.py](sensors/tls_probe.py)):** Verifica em runtime se o endpoint negocia `TLSv1.3` e grupos hibridos como `X25519MLKEM768` ou `SecP384r1MLKEM1024`.
- **Laboratorio Antes/Depois ([examples/](examples/)):** Compara exemplos legados em Nginx, Go e Python ([before/](examples/before/)) com padroes CNSA 2.0 ([after/](examples/after/)).

## Como agentes e times usam este repo?

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/pt-BR/v-install-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/pt-BR/v-install-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/pt-BR/v-install-phone-light.svg">
  <img src="docs/art/pt-BR/v-install-light.svg" width="1280" alt="Gravura de um selo com skills/ pressionando a mesma marca CNSA 2.0 em seis folhas: Claude Code, Codex, Cursor, Antigravity, AI Chat e GitHub CI.">
</picture>

O repositorio atende tanto **times AI-assisted** (prompts + templates) quanto **Agentic AI** (`AGENTS.md` + `SKILL.md` para Claude Code, Codex, Cursor e Antigravity).

| Skill | O que o agente executa |
|---|---|
| [pqc-inventory](skills/pqc-inventory/SKILL.md) | Roda `scan.py` + `tls_probe.py`, gera CBOM CycloneDX 1.6 e ondas HNDL |
| [pqc-edge-tls](skills/pqc-edge-tls/SKILL.md) | Migra bordas para TLS 1.3 + `X25519MLKEM768` e valida no endpoint |
| [pqc-crypto-agility](skills/pqc-crypto-agility/SKILL.md) | Extrai criptografia hardcoded para um `AlgorithmRegistry` versionado |
| [pqc-vendor-hardware](skills/pqc-vendor-hardware/SKILL.md) | Separa firmware atualizavel de hardware legado isolado e gera RFPs |
| [pqc-migration-roadmap](skills/pqc-migration-roadmap/SKILL.md) | Monta plano em 3 ondas e configura gate de regressao em PR |

## Qual guia usar?

Cada guia em [guides/](guides/) traz um prompt pronto para copiar e usar no ChatGPT, Claude ou Gemini.

| Guia | Foco | Artefato |
|---|---|---|
| [01: Inventario e CBOM](guides/01-inventory-cbom.md) | Descoberta em codigo, config e TLS real | Saida CycloneDX 1.6 |
| [02: Triagem HNDL](guides/02-hndl-risk-triage.md) | Priorizacao por retencao e exposicao | [Matriz HNDL](templates/hndl-risk-matrix.md) |
| [03: TLS Hibrido na Borda](guides/03-hybrid-tls-edge.md) | TLS 1.3 + `X25519MLKEM768` em Nginx e Go | [Exemplos After](examples/after/) |
| [04: Crypto-Agility](guides/04-crypto-agility-code.md) | Envelopes versionados e registro de algoritmos | [Template de ADR](templates/adr-crypto-agility.md) |
| [05: Firmware e Fornecedores](guides/05-firmware-hardware-vendors.md) | HSMs, raizes de confianca e compras | [RFP CNSA 2.0](templates/vendor-cnsa-2.0-rfp.md) |
| [06: Roadmap de Migracao](guides/06-migration-roadmap.md) | Plano em 3 ondas e gate de PR no CI | [Workflow PR Gate](.github/workflows/pqc-gate-example.yml) |

## Guardrails

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/art/pt-BR/v-guardrails-phone-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/pt-BR/v-guardrails-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/art/pt-BR/v-guardrails-phone-light.svg">
  <img src="docs/art/pt-BR/v-guardrails-light.svg" width="1280" alt="Gravura de tres colunas classicas sustentando um frontao: Sensores Primeiro, Sem Cripto Propria e Escopo Honesto.">
</picture>

Sempre ativos em [rules/crypto-agility-guard.md](rules/crypto-agility-guard.md) e [AGENTS.md](AGENTS.md):

- **Sensores primeiro:** Rode `scan.py` e `tls_probe.py` antes de propor ou editar mudancas criptograficas.
- **Sem cripto propria:** Nunca implemente ML-KEM, ML-DSA, SLH-DSA ou simetricos manualmente; use apenas stdlib validada (`OpenSSL 3.5+`, Go `crypto/mlkem`, `liboqs` ou KMS).
- **Escopo honesto:** Separe crypto-agility em codigo de raizes de confianca em hardware, firmware de HSM e compras com fornecedores.

## O que este repositorio nao faz

- Nao implementa matematica criptografica propria (nunca publique criptografia customizada gerada por IA).
- Nao substitui scanners AST completos para monorepos gigantes (combine com `cbomkit-theia` ou `Semgrep`).
- Nao atualiza firmware de HSM ou raizes de confianca de hardware via edicao de codigo.
- Nao garante certificacao regulatoria por si so; valide mudancas com sua equipe de seguranca e compliance.

## Fontes Primarias

- [Comunicado Oficial da NSA (2 dez 2026): Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NIST Post-Quantum Cryptography Standards (FIPS 203, 204, 205)](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CycloneDX 1.6 Specification (CBOM)](https://cyclonedx.org/specification/overview/)

Mantido por Tiago Vilas Boas sob licenca [MIT](LICENSE). Sistema de artes documentado em [docs/art/README.md](docs/art/README.md). Consulte [SECURITY.md](SECURITY.md) e [CONTRIBUTING.md](CONTRIBUTING.md).
