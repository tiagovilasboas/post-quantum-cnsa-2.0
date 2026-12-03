"""Static rules for detecting quantum-vulnerable and non-CNSA-2.0 cryptography."""

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Iterable, List, Optional, Tuple


@dataclass(frozen=True)
class CryptoRule:
    """Single deterministic cryptographic discovery rule."""

    rule_id: str
    title: str
    severity: str
    algorithm: str
    pattern: re.Pattern[str]
    file_extensions: Tuple[str, ...]
    cnsa_2_0_target: str
    hndl_impact: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    """Single rule match in a scanned file."""

    rule_id: str
    title: str
    severity: str
    algorithm: str
    file_path: str
    line: int
    snippet: str
    cnsa_2_0_target: str
    hndl_impact: str
    remediation: str


CODE_EXTS: Tuple[str, ...] = (
    ".py",
    ".go",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".java",
    ".kt",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".conf",
    ".nginx",
    ".tf",
    ".tfvars",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".env",
    ".sh",
    ".pem",
    ".key",
    ".csr",
)

TLS_CONFIG_EXTS: Tuple[str, ...] = (
    ".conf",
    ".nginx",
    ".tf",
    ".tfvars",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".go",
    ".py",
    ".js",
    ".ts",
    ".java",
    ".rs",
)


def build_rules() -> Tuple[CryptoRule, ...]:
    """Return the built-in CNSA 2.0 and NIST PQC discovery rules."""
    return (
        CryptoRule(
            rule_id="PQC-RSA-001",
            title="Quantum-vulnerable RSA key or signature usage",
            severity="high",
            algorithm="RSA",
            pattern=re.compile(
                r"(?:\brsa\.GenerateKey\b|\bgenerate_private_key\b|\bRSA(?:1024|2048|3072|4096)?\b|"
                r"generateKeyPairSync\s*\(\s*['\"]rsa['\"]|['\"]RS(?:256|384|512)['\"]|\bPKCS1v15\b)"
            ),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="ML-KEM-1024 (FIPS 203) for key exchange; ML-DSA-87 (FIPS 204) for signatures",
            hndl_impact="high - encrypted traffic or tokens can be decrypted retroactively",
            remediation="Replace RSA key exchange with X25519MLKEM768/ML-KEM-1024 and RSA signatures with ML-DSA-87 via a crypto-agile registry.",
        ),
        CryptoRule(
            rule_id="PQC-ECC-001",
            title="Classical ECC/ECDSA/X25519-only asymmetric cryptography",
            severity="high",
            algorithm="ECDSA/ECDH",
            pattern=re.compile(
                r"(?:\becdsa\.GenerateKey\b|\belliptic\.P(?:224|256|384|521)\b|\bSECP(?:256R1|384R1|521R1)\b|"
                r"['\"]ES(?:256|384|512)['\"]|\bEd25519\b|\bsecp256r1\b|\bprime256v1\b|"
                r"ssl_ecdh_curve\s+(?!.*MLKEM)\S*X25519\b)"
            ),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="X25519MLKEM768 (hybrid TLS) / ML-KEM-1024 / ML-DSA-87",
            hndl_impact="high - classical ECC key agreement is vulnerable to Shor's algorithm",
            remediation="Use hybrid X25519MLKEM768 for TLS 1.3 and plan ML-DSA-87 migration for certificates and token signing.",
        ),
        CryptoRule(
            rule_id="PQC-DH-001",
            title="Classical Diffie-Hellman or DSA usage",
            severity="high",
            algorithm="DH/DSA",
            pattern=re.compile(r"(?:\bssl_dhparam\b|\bDiffieHellman\b|\bdhparam\b|\bDSA_generate_key\b|\bDSS1\b)"),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
            hndl_impact="high - finite-field DH and DSA are broken by quantum computers",
            remediation="Remove static DH parameters and migrate key exchange to TLS 1.3 with X25519MLKEM768.",
        ),
        CryptoRule(
            rule_id="PQC-TLS-001",
            title="Legacy TLS protocol (< TLS 1.3)",
            severity="critical",
            algorithm="TLS-1.2-or-older",
            pattern=re.compile(
                r"(?:ssl_protocols\s+[^;]*\bTLSv1(?:\.[012])?(?!\.\d)\b|VersionTLS1[012]\b|"
                r"PROTOCOL_TLSv1(?:_[12])?\b|min_protocol_version\s*=\s*['\"]?TLSv1(?:\.[012])?(?!\.\d))"
            ),
            file_extensions=TLS_CONFIG_EXTS,
            cnsa_2_0_target="TLS 1.3 with X25519MLKEM768 or SecP384r1MLKEM1024",
            hndl_impact="critical - TLS 1.2 and older cannot negotiate ML-KEM hybrid groups",
            remediation="Enforce TLS 1.3 minimum and enable hybrid PQ key exchange groups on edge proxies and servers.",
        ),
        CryptoRule(
            rule_id="PQC-HASH-001",
            title="Weak or non-CNSA-2.0 hash primitive (MD5 / SHA-1)",
            severity="high",
            algorithm="SHA-1/MD5",
            pattern=re.compile(
                r"(?:\bhashlib\.(?:md5|sha1)\b|\bcrypto/(?:md5|sha1)\b|\bsha1\.New\b|\bmd5\.New\b|"
                r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]|MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-1)['\"])"
            ),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="SHA-384 or SHA-512 (CNSA 2.0)",
            hndl_impact="medium - classical collision weaknesses violate CNSA 2.0 baseline",
            remediation="Replace MD5 and SHA-1 digests with SHA-384 or SHA-512.",
        ),
        CryptoRule(
            rule_id="PQC-SYM-001",
            title="Sub-256-bit symmetric cipher (AES-128)",
            severity="medium",
            algorithm="AES-128",
            pattern=re.compile(r"(?:\bAES[-_]?128(?:[-_](?:GCM|CBC|CTR))?\b|\baes-128-(?:gcm|cbc|ctr)\b)"),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="AES-256-GCM (CNSA 2.0)",
            hndl_impact="medium - Grover's algorithm reduces effective symmetric security margin",
            remediation="Upgrade symmetric encryption to AES-256-GCM for CNSA 2.0 compliance.",
        ),
        CryptoRule(
            rule_id="PQC-PEM-001",
            title="Embedded classical private key PEM header",
            severity="high",
            algorithm="PEM-Private-Key",
            pattern=re.compile(r"BEGIN (?:RSA|EC|DSA) PRIVATE KEY"),
            file_extensions=CODE_EXTS,
            cnsa_2_0_target="Managed KMS/HSM keys with ML-DSA-87 roadmap",
            hndl_impact="high - hardcoded classical key material risks long-term exposure",
            remediation="Move keys out of source control into a KMS/HSM supporting crypto-agility and PQC migration.",
        ),
    )


def _is_comment_only(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", "/*", "*", "--"))


def scan_line(
    line: str,
    line_num: int,
    file_path: str,
    ext: str,
    rules: Iterable[CryptoRule],
) -> List[Finding]:
    """Check one line against matching rules and return all matches."""
    if not line or "pqc-scan: ignore" in line:
        return []
    if _is_comment_only(line) and "BEGIN " not in line:
        return []
    matches: List[Finding] = []
    for rule in rules:
        if ext and ext not in rule.file_extensions:
            continue
        if rule.pattern.search(line):
            matches.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    algorithm=rule.algorithm,
                    file_path=file_path,
                    line=line_num,
                    snippet=line.strip()[:160],
                    cnsa_2_0_target=rule.cnsa_2_0_target,
                    hndl_impact=rule.hndl_impact,
                    remediation=rule.remediation,
                )
            )
    return matches


def scan_file(path: Path, display_path: str, rules: Iterable[CryptoRule]) -> List[Finding]:
    """Scan a single text file line by line and return all cryptographic findings."""
    ext = path.suffix.lower()
    findings: List[Finding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return findings
    for idx, line in enumerate(content.splitlines(), start=1):
        findings.extend(scan_line(line, idx, display_path, ext, rules))
    return findings
