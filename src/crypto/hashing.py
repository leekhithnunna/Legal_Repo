"""SHA-256 integrity hashing."""
from cryptography.hazmat.primitives import hashes


def sha256_bytes(data: bytes) -> str:
    """Return the hex-encoded SHA-256 digest of data."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize().hex()
