"""Unit tests for PQC discovery sensors, CBOM/SARIF outputs, TLS probe parser, and skill validator."""

import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from examples.after.crypto_envelope import AlgorithmRegistry
from sensors.cbom import build_cbom, build_sarif
from sensors.rules import build_rules, scan_file
from sensors.scan import main as scan_main, render_output
from sensors.tls_probe import parse_s_client_output
from sensors.validate_skills import validate_python_limits, validate_required_docs, validate_skills


class SensorSuiteTests(unittest.TestCase):
    """Deterministic checks across scanner, CBOM/SARIF, TLS parser, and repository hygiene."""

    def test_before_examples_trigger_findings_and_fail_gate(self) -> None:
        before_dir = REPO_ROOT / "examples" / "before"
        exit_code = scan_main([str(before_dir), "--fail-on", "high"])
        self.assertEqual(exit_code, 1)

        rules = build_rules()
        findings = []
        for path in sorted(before_dir.iterdir()):
            findings.extend(scan_file(path, path.name, rules))
        rule_ids = {item.rule_id for item in findings}
        self.assertTrue({"PQC-RSA-001", "PQC-ECC-001", "PQC-TLS-001", "PQC-HASH-001"}.issubset(rule_ids))

    def test_after_examples_pass_high_gate(self) -> None:
        after_dir = REPO_ROOT / "examples" / "after"
        exit_code = scan_main([str(after_dir), "--fail-on", "high"])
        self.assertEqual(exit_code, 0)

    def test_cbom_and_sarif_schemas(self) -> None:
        before_dir = REPO_ROOT / "examples" / "before"
        rules = build_rules()
        findings = []
        for path in sorted(before_dir.iterdir()):
            findings.extend(scan_file(path, path.name, rules))

        cbom = json.loads(render_output(findings, before_dir, "cbom"))
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertGreater(len(cbom["components"]), 0)
        self.assertEqual(cbom["components"][0]["type"], "cryptographic-asset")

        sarif = build_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        self.assertIn("physicalLocation", sarif["runs"][0]["results"][0]["locations"][0])

    def test_tls_probe_parser_hybrid_and_classical(self) -> None:
        hybrid_out = (
            "Negotiated TLS1.3 group: X25519MLKEM768\n"
            "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
            "Protocol: TLSv1.3\n"
        )
        ver, cipher, group, pqc_ok = parse_s_client_output(hybrid_out)
        self.assertEqual(ver, "TLSv1.3")
        self.assertEqual(cipher, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(group, "X25519MLKEM768")
        self.assertTrue(pqc_ok)

        classical_out = (
            "Peer Temp Key: X25519, 253 bits\n"
            "SSL-Session:\n"
            "    Protocol  : TLSv1.3\n"
            "    Cipher    : TLS_AES_256_GCM_SHA384\n"
        )
        ver2, cipher2, group2, pqc_ok2 = parse_s_client_output(classical_out)
        self.assertEqual(ver2, "TLSv1.3")
        self.assertEqual(cipher2, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(group2, "X25519, 253 bits")
        self.assertFalse(pqc_ok2)

    def test_crypto_envelope_example_and_repo_validation(self) -> None:
        registry = AlgorithmRegistry()
        header = registry.active_header()
        self.assertEqual(header.kem_alg, "ML-KEM-1024")
        self.assertEqual(header.sig_alg, "ML-DSA-87")
        self.assertEqual(len(registry.digest(b"cnsa-2.0")), 96)

        self.assertEqual(validate_required_docs(REPO_ROOT), [])
        self.assertEqual(validate_skills(REPO_ROOT), [])
        self.assertEqual(validate_python_limits(REPO_ROOT), [])


if __name__ == "__main__":
    unittest.main()
