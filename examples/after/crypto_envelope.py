"""Crypto-agile envelope pattern for CNSA 2.0 transitions without caller rewrites."""

from dataclasses import dataclass
import hashlib
from typing import Callable, Dict


@dataclass(frozen=True)
class EnvelopeHeader:
    """Versioned header carrying algorithm and key identifiers for rotation."""

    version: int
    kem_alg: str
    sig_alg: str
    aead_alg: str
    hash_alg: str
    key_id: str


class AlgorithmRegistry:
    """Decouples application callers from concrete cryptographic primitives."""

    def __init__(self) -> None:
        self._hashers: Dict[str, Callable[[bytes], str]] = {
            "SHA-384": lambda data: hashlib.sha384(data).hexdigest(),
            "SHA-512": lambda data: hashlib.sha512(data).hexdigest(),
        }
        self._active_profile = EnvelopeHeader(
            version=2,
            kem_alg="ML-KEM-1024",
            sig_alg="ML-DSA-87",
            aead_alg="AES-256-GCM",
            hash_alg="SHA-384",
            key_id="kms://keys/cnsa2-primary-v2",
        )

    def active_header(self) -> EnvelopeHeader:
        """Return the currently active CNSA 2.0 envelope profile."""
        return self._active_profile

    def digest(self, payload: bytes, alg: str | None = None) -> str:
        """Compute a CNSA 2.0 compliant digest via registry lookup."""
        target = alg or self._active_profile.hash_alg
        if target not in self._hashers:
            raise ValueError(f"Unsupported digest algorithm: {target}")
        return self._hashers[target](payload)
