"""Legacy token and digest example showing quantum-vulnerable primitives."""

import hashlib


JWT_ALG = "RS256"
KEY_SIZE_BITS = 2048  # RSA2048 hardcoded


def fingerprint_payload(payload: bytes) -> str:
    """Legacy SHA-1 digest used for artifact checksums."""
    return hashlib.sha1(payload).hexdigest()


def build_key_spec() -> dict[str, object]:
    """Return a non-agile classical key specification."""
    return {
        "algorithm": "RSA",
        "key_bits": KEY_SIZE_BITS,
        "jwt_alg": JWT_ALG,
    }
