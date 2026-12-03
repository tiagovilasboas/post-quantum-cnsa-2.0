#!/usr/bin/env python3
"""Deterministic scanner for quantum-vulnerable cryptography and CNSA 2.0 readiness."""

import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import sys
from typing import Dict, List, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sensors.cbom import build_cbom, build_sarif
from sensors.rules import Finding, build_rules, scan_file

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "art"}
DOC_EXTS = {".md", ".txt", ".rst"}
SEVERITY_RANK: Dict[str, int] = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SELF_ROOT = Path(__file__).resolve().parent.parent
SELF_FILES = {
    (SELF_ROOT / "sensors" / "rules.py").resolve(),
    (SELF_ROOT / "sensors" / "cbom.py").resolve(),
    (SELF_ROOT / "sensors" / "tls_probe.py").resolve(),
    (SELF_ROOT / "tests" / "test_sensors.py").resolve(),
}


def collect_files(target: Path, include_docs: bool) -> List[Path]:
    """Walk target path and return regular files eligible for scanning."""
    if target.is_file():
        return [target]
    files: List[Path] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not include_docs and path.suffix.lower() in DOC_EXTS:
            continue
        if path.resolve() in SELF_FILES:
            continue
        files.append(path)
    return files


def format_text(findings: Sequence[Finding], target: Path) -> str:
    """Render findings as a concise human-readable report."""
    if not findings:
        return f"PASS: 0 quantum-vulnerable patterns found in {target}\n"
    counts = Counter(f.severity for f in findings)
    lines = [
        f"PQC/CNSA 2.0 Scan: {len(findings)} finding(s) in {target}",
        "Summary: "
        + ", ".join(f"{sev}={counts[sev]}" for sev in ("critical", "high", "medium", "low") if counts[sev]),
        "",
    ]
    for item in findings:
        lines.append(
            f"[{item.severity.upper()}] {item.rule_id} {item.file_path}:{item.line} "
            f"({item.algorithm}) -> {item.cnsa_2_0_target}"
        )
        lines.append(f"  code: {item.snippet}")
    return "\n".join(lines) + "\n"


def render_output(findings: List[Finding], target: Path, fmt: str) -> str:
    """Serialize findings in text, json, cbom (CycloneDX 1.6), or sarif (2.1.0)."""
    if fmt == "json":
        return json.dumps([asdict(f) for f in findings], indent=2) + "\n"
    if fmt == "cbom":
        return json.dumps(build_cbom(findings, target.name), indent=2) + "\n"
    if fmt == "sarif":
        return json.dumps(build_sarif(findings), indent=2) + "\n"
    return format_text(findings, target)


def should_fail(findings: Sequence[Finding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail_on threshold."""
    threshold = SEVERITY_RANK[fail_on]
    if threshold == 0:
        return False
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(description="Scan code and configs for PQC / CNSA 2.0 gaps.")
    parser.add_argument("target", nargs="?", default=".", help="File or directory to scan (default: .)")
    parser.add_argument(
        "--format",
        choices=("text", "json", "cbom", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("--out", help="Write output to file instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="Exit non-zero if findings meet or exceed this severity",
    )
    parser.add_argument("--include-docs", action="store_true", help="Include .md/.txt/.rst files")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2
    rules = build_rules()
    findings: List[Finding] = []
    base = target if target.is_dir() else target.parent
    for file_path in collect_files(target, args.include_docs):
        rel = str(file_path.relative_to(base)) if target.is_dir() else file_path.name
        findings.extend(scan_file(file_path, rel, rules))
    output = render_output(findings, target, args.format)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 1 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
