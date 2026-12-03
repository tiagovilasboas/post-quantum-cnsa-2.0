"""Formatters for CycloneDX 1.6 CBOM and SARIF 2.1.0 outputs."""

from datetime import datetime, timezone
from typing import Any, Dict, List
import uuid

from sensors.rules import Finding


SEVERITY_TO_SARIF = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _algorithm_metadata(algorithm: str) -> Dict[str, Any]:
    mapping = {
        "RSA": ("pke", 2048, "shor-vulnerable"),
        "ECDSA/ECDH": ("signature", 256, "shor-vulnerable"),
        "DH/DSA": ("key-agree", 2048, "shor-vulnerable"),
        "TLS-1.2-or-older": ("protocol", 128, "no-pqc-hybrid-kex"),
        "SHA-1/MD5": ("hash", 160, "classical-collision-weak"),
        "AES-128": ("ae", 128, "below-cnsa-2.0-256-bit"),
        "PEM-Private-Key": ("key-material", 2048, "hardcoded-classical-key"),
    }
    primitive, key_bits, quantum_status = mapping.get(algorithm, ("other", 0, "review-required"))
    return {
        "primitive": primitive,
        "classicalSecurityLevel": key_bits,
        "nistQuantumSecurityLevel": 0,
        "quantumStatus": quantum_status,
    }


def build_cbom(findings: List[Finding], target_name: str) -> Dict[str, Any]:
    """Generate a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) dictionary."""
    grouped: Dict[str, List[Finding]] = {}
    for item in findings:
        grouped.setdefault(item.algorithm, []).append(item)

    components: List[Dict[str, Any]] = []
    for algorithm, items in sorted(grouped.items()):
        meta = _algorithm_metadata(algorithm)
        occurrences = [
            {"location": f.file_path, "line": f.line}
            for f in items
        ]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{algorithm.lower().replace('/', '-')}",
                "name": algorithm,
                "evidence": {"occurrences": occurrences},
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": meta["primitive"],
                        "classicalSecurityLevel": meta["classicalSecurityLevel"],
                        "nistQuantumSecurityLevel": meta["nistQuantumSecurityLevel"],
                    },
                },
                "properties": [
                    {"name": "pqc:cnsa_2_0_target", "value": items[0].cnsa_2_0_target},
                    {"name": "pqc:hndl_impact", "value": items[0].hndl_impact},
                    {"name": "pqc:quantum_status", "value": meta["quantumStatus"]},
                ],
            }
        )

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "post-quantum-cnsa-2.0-sensor",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": target_name,
            },
        },
        "components": components,
    }


def build_sarif(findings: List[Finding]) -> Dict[str, Any]:
    """Generate a SARIF 2.1.0 dictionary suitable for GitHub Code Scanning."""
    seen_rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for item in findings:
        if item.rule_id not in seen_rules:
            seen_rules[item.rule_id] = {
                "id": item.rule_id,
                "name": item.algorithm,
                "shortDescription": {"text": item.title},
                "fullDescription": {"text": f"{item.remediation} Target: {item.cnsa_2_0_target}"},
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF.get(item.severity, "warning")},
                "properties": {"tags": ["security", "post-quantum", "cnsa-2.0"]},
            }
        results.append(
            {
                "ruleId": item.rule_id,
                "level": SEVERITY_TO_SARIF.get(item.severity, "warning"),
                "message": {
                    "text": f"{item.title} ({item.algorithm}). Target: {item.cnsa_2_0_target}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.file_path},
                            "region": {"startLine": item.line},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "post-quantum-cnsa-2.0-sensor",
                        "version": "1.0.0",
                        "rules": list(seen_rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
