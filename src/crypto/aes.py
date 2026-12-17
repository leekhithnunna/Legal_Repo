"""AES-256-GCM authenticated encryption for document payloads.

GCM provides confidentiality and integrity in one operation (no manual
padding, no separate MAC). The nonce must never be reused with the same
key, so a fresh random 12-byte nonce is generated per document.
"""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 32  # 256-bit key
NONCE_SIZE = 12  # 96-bit nonce, the standard/recommended size for GCM
TAG_SIZE = 16  # 128-bit authentication tag


def generate_key() -> bytes:
    return os.urandom(AES_KEY_SIZE)


def generate_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)


def aes_gcm_encrypt(data: bytes, key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    """Encrypt data, returning (ciphertext, auth_tag) as separate values.

    AESGCM.encrypt appends the tag to the ciphertext; split it off here so
    the metadata bundle can carry it as an explicit field.
    """
    aesgcm = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(nonce, data, None)
    return ct_and_tag[:-TAG_SIZE], ct_and_tag[-TAG_SIZE:]


def aes_gcm_decrypt(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
    """Decrypt ciphertext, verifying the auth tag. Raises
    cryptography.exceptions.InvalidTag if the ciphertext or tag was
    tampered with.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, None)
