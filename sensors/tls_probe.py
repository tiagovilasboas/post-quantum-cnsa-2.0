#!/usr/bin/env python3
"""Live TLS 1.3 hybrid post-quantum key-exchange probe via OpenSSL CLI."""

import argparse
from dataclasses import asdict, dataclass
import json
import re
import shutil
import subprocess
import sys
from typing import Optional, Sequence, Tuple

HYBRID_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:X25519"
PQC_GROUP_MARKERS = ("MLKEM", "KYBER")


@dataclass(frozen=True)
class TlsProbeResult:
    """Structured result from probing a TLS endpoint for hybrid PQC support."""

    host: str
    port: int
    openssl_version: str
    local_pqc_capable: bool
    tls_version: Optional[str]
    cipher: Optional[str]
    negotiated_group: Optional[str]
    pqc_hybrid_negotiated: bool
    error: Optional[str] = None


def parse_s_client_output(stdout: str, stderr: str = "") -> Tuple[Optional[str], Optional[str], Optional[str], bool]:
    """Extract TLS version, cipher, key-exchange group, and PQC hybrid status."""
    combined = f"{stdout}\n{stderr}"
    proto_match = re.search(r"(?:Protocol|SSL-Session:[\s\S]*?Protocol)\s*:\s*([^\r\n]+)", combined)
    cipher_match = re.search(r"(?:Cipher\s*:\s*|Cipher is\s+)([^\r\n]+)", combined)
    group_match = re.search(
        r"(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key)\s*:\s*([^\r\n]+)",
        combined,
    )
    tls_version = proto_match.group(1).strip() if proto_match else None
    cipher = cipher_match.group(1).strip() if cipher_match else None
    group_raw = group_match.group(1).strip() if group_match else None
    pqc_ok = bool(group_raw and any(marker in group_raw.upper() for marker in PQC_GROUP_MARKERS))
    return tls_version, cipher, group_raw, pqc_ok


def check_local_openssl() -> Tuple[str, bool]:
    """Check installed OpenSSL version and whether ML-KEM hybrid groups are supported."""
    if not shutil.which("openssl"):
        return "not-installed", False
    ver = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=5)
    version_str = ver.stdout.strip() or ver.stderr.strip() or "unknown"
    kems = subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True, timeout=5)
    has_pqc = "MLKEM" in kems.stdout.upper() or "ML-KEM" in kems.stdout.upper()
    return version_str, has_pqc


def parse_host_port(raw: str) -> Tuple[str, int]:
    """Split host[:port] into (host, port)."""
    if ":" in raw and not raw.endswith("]"):
        host, port_str = raw.rsplit(":", 1)
        return host, int(port_str)
    return raw, 443


def probe_endpoint(host: str, port: int, timeout_s: int = 10) -> TlsProbeResult:
    """Connect to host:port with OpenSSL s_client and inspect negotiated group."""
    version_str, local_pqc = check_local_openssl()
    if version_str == "not-installed":
        return TlsProbeResult(host, port, version_str, False, None, None, None, False, "openssl not found in PATH")
    cmd = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-tls1_3",
    ]
    if local_pqc:
        cmd.extend(["-groups", HYBRID_GROUPS])
    try:
        proc = subprocess.run(cmd, input="Q\n", capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return TlsProbeResult(host, port, version_str, local_pqc, None, None, None, False, f"timeout after {timeout_s}s")
    tls_ver, cipher, group, pqc_ok = parse_s_client_output(proc.stdout, proc.stderr)
    err = None if tls_ver else (proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "handshake failed")
    return TlsProbeResult(host, port, version_str, local_pqc, tls_ver, cipher, group, pqc_ok, err)


def format_probe_text(res: TlsProbeResult) -> str:
    """Format a TlsProbeResult for terminal output."""
    status = "PASS (hybrid PQC active)" if res.pqc_hybrid_negotiated else "WARN (no hybrid PQC group negotiated)"
    if res.error:
        status = f"ERROR ({res.error})"
    return (
        f"Target: {res.host}:{res.port}\n"
        f"Local OpenSSL: {res.openssl_version} (pqc_capable={res.local_pqc_capable})\n"
        f"TLS Version: {res.tls_version or 'unknown'}\n"
        f"Cipher: {res.cipher or 'unknown'}\n"
        f"Key Exchange Group: {res.negotiated_group or 'unknown'}\n"
        f"Status: {status}\n"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="Probe a live TLS endpoint for hybrid PQC (ML-KEM) negotiation.")
    parser.add_argument("target", help="Hostname or host:port (example: cloudflare.com)")
    parser.add_argument("--timeout", type=int, default=10, help="Connection timeout in seconds (default: 10)")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)
    host, port = parse_host_port(args.target)
    result = probe_endpoint(host, port, args.timeout)
    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        sys.stdout.write(format_probe_text(result))
    if result.error:
        return 2
    return 0 if result.pqc_hybrid_negotiated else 1


if __name__ == "__main__":
    raise SystemExit(main())
