"""RSA-PSS digital signatures over the document's SHA-256 hash.

The hash is signed directly via ``utils.Prehashed`` rather than being
re-hashed inside ``sign``/``verify`` -- this signs the SHA-256(doc) value
itself, matching the pipeline's "sign doc_hash" step exactly.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils

_PSS_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign_hash(doc_hash_hex: str, private_key) -> bytes:
    digest = bytes.fromhex(doc_hash_hex)
    return private_key.sign(digest, _PSS_PADDING, utils.Prehashed(hashes.SHA256()))


def verify_signature(doc_hash_hex: str, signature: bytes, public_key) -> bool:
    digest = bytes.fromhex(doc_hash_hex)
    try:
        public_key.verify(signature, digest, _PSS_PADDING, utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
