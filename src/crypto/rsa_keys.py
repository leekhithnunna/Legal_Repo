"""RSA keypair management and RSA-OAEP key wrapping."""
from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

DEFAULT_KEY_SIZE = 2048


def generate_keypair(key_size: int = DEFAULT_KEY_SIZE):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def save_keypair(private_key, public_key, private_path: Path, public_path: Path, password: bytes | None = None) -> None:
    encryption = (
        serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    )
    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
    )
    public_path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def load_private_key(path: Path, password: bytes | None = None):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=password)


def load_public_key(path: Path):
    return serialization.load_pem_public_key(Path(path).read_bytes())


def wrap_key(aes_key: bytes, public_key) -> bytes:
    """RSA-OAEP encrypt an AES key under the repository's RSA public key."""
    return public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def unwrap_key(wrapped_key: bytes, private_key) -> bytes:
    """RSA-OAEP decrypt a wrapped AES key using the repository's RSA private key."""
    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
