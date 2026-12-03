# post-quantum-cnsa-2.0

> Guias AI-assisted, skills Agentic AI e sensores sem dependencias externas para migrar de RSA/ECC para NSA CNSA 2.0 e criptografia pos-quantica do NIST (ML-KEM, ML-DSA, FIPS 203/204/205).

[English](README.md) | [Inicio em 60s](#como-comecar-em-60-segundos) | [Tabela de Migracao](#o-que-substitui-a-criptografia-classica) | [Guias](#qual-guia-usar) | [Skills](#como-agentes-de-ia-usam-este-repo) | [Sensores](#o-que-os-sensores-verificam) | [Fontes](#fontes-primarias)

```mermaid
flowchart LR
  Scan["Rodar sensores CBOM e TLS"] --> Triage["Pontuar risco HNDL"]
  Triage --> Edge["Ativar TLS 1.3 hibrido"]
  Edge --> Code["Refatorar para crypto agility"]
  Code --> Gate["Travar PR gate e RFP"]
```

## O que substitui a criptografia classica?

| Dominio | Legado / Vulneravel | Alvo: CNSA 2.0 / NIST PQC | Padrao |
|---|---|---|---|
| Troca de Chaves e TLS | RSA, ECDH, DH, TLS 1.2 | `X25519MLKEM768` hibrido, `ML-KEM-1024` | NIST FIPS 203 |
| Assinaturas Digitais | RSA, ECDSA, Ed25519, DSA | `ML-DSA-87`, `SLH-DSA` | NIST FIPS 204 / 205 |
| Firmware e Boot | Assinatura RSA / ECDSA | `LMS`, `XMSS`, `ML-DSA-87` | NIST SP 800-208 |
| Simetrica e Hash | AES-128, SHA-1, MD5 | `AES-256`, `SHA-384`, `SHA-512` | NSA CNSA 2.0 |

## Como comecar em 60 segundos?

1. **Clone o repositorio** (usa apenas Python 3 padrao, sem pacotes externos):
   ```bash
   git clone https://github.com/tiagovilasboas/post-quantum-cnsa-2.0.git
   cd post-quantum-cnsa-2.0
   ```
2. **Escaneie um codigo e gere um CBOM CycloneDX 1.6:**
   ```bash
   python3 sensors/scan.py examples/before --format cbom --out cbom.json
   ```
3. **Teste um endpoint TLS real para troca de chaves pos-quantica hibrida:**
   ```bash
   python3 sensors/tls_probe.py cloudflare.com
   ```
4. **Escolha seu fluxo:** copie os prompts em [guides/](guides/) para usar em qualquer chat de IA, ou carregue [skills/](skills/) e [AGENTS.md](AGENTS.md) no Claude Code, Codex, Cursor ou Antigravity.

## Por que essa migracao e urgente agora?

Em 2 de dezembro de 2026, a NSA recomendou acelerar imediatamente a transicao para o padrao CNSA 2.0. O alerta combina tres frentes: computadores quanticos futuros capazes de quebrar RSA e ECC, ataques ativos de **Harvest Now, Decrypt Later** (capturar trafego criptografado hoje para quebrar depois) e descobertas reportadas por empresas de **Frontier AI** sobre vulnerabilidades em sistemas criptograficos classicos em uso.

Alem disso, agentes de codigo tendem a gerar `RSA-2048` ou `ECDSA` hardcoded por padrao. Este harness une sensores deterministicos e guardrails para evitar nova divida tecnica.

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

## Como agentes de IA usam este repo?

O repositorio segue o padrao aberto `AGENTS.md` + `SKILL.md` e inclui a regra continua [rules/crypto-agility-guard.md](rules/crypto-agility-guard.md).

| Skill | O que o agente executa |
|---|---|
| [pqc-inventory](skills/pqc-inventory/SKILL.md) | Roda `scan.py` + `tls_probe.py`, gera CBOM CycloneDX 1.6 e ondas HNDL |
| [pqc-edge-tls](skills/pqc-edge-tls/SKILL.md) | Migra bordas para TLS 1.3 + `X25519MLKEM768` e valida no endpoint |
| [pqc-crypto-agility](skills/pqc-crypto-agility/SKILL.md) | Extrai criptografia hardcoded para um `AlgorithmRegistry` versionado |
| [pqc-vendor-hardware](skills/pqc-vendor-hardware/SKILL.md) | Separa firmware atualizavel de hardware legado isolado e gera RFPs |
| [pqc-migration-roadmap](skills/pqc-migration-roadmap/SKILL.md) | Monta plano em 3 ondas e configura gate de regressao em PR |

## O que os sensores verificam?

Todas as ferramentas em [sensors/](sensors/) usam apenas a biblioteca padrao do Python 3 (mais o binario `openssl` local para probes de rede).

- **Scanner estatico ([scan.py](sensors/scan.py)):** Detecta `RSA`, `ECDSA`/`ECDH`/`X25519` puro, `DH`/`DSA`, `TLS < 1.3`, `SHA-1`/`MD5`, `AES-128` e chaves PEM em codigo; gera `text`, `json`, `cbom` (CycloneDX 1.6) ou `sarif` (2.1.0).
- **Probe TLS ([tls_probe.py](sensors/tls_probe.py)):** Verifica em runtime se o endpoint negocia `TLSv1.3` e grupos hibridos como `X25519MLKEM768` ou `SecP384r1MLKEM1024`.
- **Laboratorio Antes/Depois ([examples/](examples/)):** Compara exemplos legados em Nginx, Go e Python ([before/](examples/before/)) com padroes CNSA 2.0 ([after/](examples/after/)).

Rode a verificacao completa localmente a qualquer momento:

```bash
make check
```

## O que este repositorio nao faz

- Nao implementa matematica criptografica propria (nunca publique criptografia customizada gerada por IA).
- Nao substitui scanners AST completos para monorepos gigantes (combine com `cbomkit-theia` ou `Semgrep`).
- Nao atualiza firmware de HSM ou raizes de confianca de hardware via edicao de codigo.
- Nao garante certificacao regulatoria por si so; valide mudancas com sua equipe de seguranca e compliance.

## Fontes Primarias

- [Comunicado Oficial da NSA (2 dez 2026): Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NIST Post-Quantum Cryptography Standards (FIPS 203, 204, 205)](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [CycloneDX 1.6 Specification (CBOM)](https://cyclonedx.org/specification/overview/)

Mantido por Tiago Vilas Boas sob licenca [MIT](LICENSE). Consulte [SECURITY.md](SECURITY.md) e [CONTRIBUTING.md](CONTRIBUTING.md).
