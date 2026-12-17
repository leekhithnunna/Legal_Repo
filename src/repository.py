"""Repository orchestration: store, retrieve, verify, list, tamper-test.

All cryptographic secrets (AES key, IV, hash, signature) live only inside
the stego PNG for a document. `encrypted/<doc_id>.enc` holds ciphertext
only, and `manifest.json` is a non-sensitive index (filename, timestamp,
page count) used for `list` and batch reporting.
"""
from __future__ import annotations

import base64
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from PIL import Image

from .crypto import aes, hashing, rsa_keys, signature
from .stego import lsb

DEFAULT_KEY_SIZE = 2048

# doc_ids are uuid4().hex[:16]; anything else is rejected before it is
# ever joined onto a filesystem path.
_DOC_ID_RE = re.compile(r"^[0-9a-f]{16}$")


@dataclass
class RepoPaths:
    root: Path

    @property
    def keys(self) -> Path:
        return self.root / "keys"

    @property
    def private_key(self) -> Path:
        return self.keys / "repo_private_key.pem"

    @property
    def public_key(self) -> Path:
        return self.keys / "repo_public_key.pem"

    @property
    def encrypted(self) -> Path:
        return self.root / "encrypted"

    @property
    def stego(self) -> Path:
        return self.root / "stego"

    @property
    def manifest(self) -> Path:
        return self.root / "manifest.json"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def recovered(self) -> Path:
        return self.root / "recovered"


class RepositoryError(Exception):
    pass


class DocumentNotFoundError(RepositoryError):
    pass


class KeyLoadError(RepositoryError):
    """The RSA private key could not be loaded (wrong or missing password)."""


class StegoCorruptError(RepositoryError):
    """The stego image's hidden metadata bundle is unreadable."""


def _doc_files(paths: RepoPaths, doc_id: str) -> tuple[Path, Path]:
    """Return (stego_path, enc_path) for doc_id, raising DocumentNotFoundError
    if doc_id is malformed or either file is missing.
    """
    if not _DOC_ID_RE.match(doc_id or ""):
        raise DocumentNotFoundError(f"No document found with doc_id={doc_id!r}")
    stego_path = paths.stego / f"{doc_id}.png"
    enc_path = paths.encrypted / f"{doc_id}.enc"
    if not stego_path.exists() or not enc_path.exists():
        raise DocumentNotFoundError(f"No document found with doc_id={doc_id!r}")
    return stego_path, enc_path


def repo_paths(repo_root: Path) -> RepoPaths:
    return RepoPaths(Path(repo_root))


def is_initialized(paths: RepoPaths) -> bool:
    return paths.private_key.exists() and paths.public_key.exists()


def init_repository(repo_root: Path, key_size: int = DEFAULT_KEY_SIZE, password: Optional[str] = None) -> RepoPaths:
    paths = repo_paths(repo_root)
    for d in (paths.keys, paths.encrypted, paths.stego, paths.logs, paths.recovered):
        d.mkdir(parents=True, exist_ok=True)

    if is_initialized(paths):
        raise RepositoryError(f"Repository already initialized at {paths.root}")

    private_key, public_key = rsa_keys.generate_keypair(key_size)
    pw_bytes = password.encode("utf-8") if password else None
    rsa_keys.save_keypair(private_key, public_key, paths.private_key, paths.public_key, pw_bytes)

    if not paths.manifest.exists():
        _save_manifest(paths, {})

    return paths


def _load_manifest(paths: RepoPaths) -> dict:
    if not paths.manifest.exists():
        return {}
    return json.loads(paths.manifest.read_text(encoding="utf-8"))


def _save_manifest(paths: RepoPaths, manifest: dict) -> None:
    # Write to a temp file and atomically swap it in, so an interruption
    # mid-write can never leave a truncated (unparseable) manifest behind.
    tmp = paths.manifest.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, paths.manifest)


def _new_doc_id() -> str:
    return uuid.uuid4().hex[:16]


def _load_private_key(paths: RepoPaths, password: Optional[str] = None):
    pw_bytes = password.encode("utf-8") if password else None
    try:
        return rsa_keys.load_private_key(paths.private_key, pw_bytes)
    except (TypeError, ValueError) as exc:
        # cryptography raises TypeError for a missing/unneeded password and
        # ValueError for a wrong one.
        raise KeyLoadError(f"Could not load private key ({exc}). Check the --password option.") from exc


def _load_public_key(paths: RepoPaths):
    return rsa_keys.load_public_key(paths.public_key)


def load_keys(paths: RepoPaths, private_key_password: Optional[str] = None):
    """Load both RSA keys once. Pass the result into store_document's
    `keys=` for a batch run, instead of re-reading + re-parsing the PEM
    private key from disk on every single document.
    """
    return _load_private_key(paths, private_key_password), _load_public_key(paths)


def store_document(
    paths: RepoPaths,
    pdf_path: Path,
    private_key_password: Optional[str] = None,
    page_count: Optional[int] = None,
    batch_label: Optional[str] = None,
    keys: Optional[tuple] = None,
) -> str:
    """Run the full store pipeline for one PDF. Returns the new doc_id.

    `keys`, if given, is a (private_key, public_key) pair from load_keys(),
    skipping the per-call PEM load/parse -- useful when storing many
    documents in a loop.
    """
    pdf_path = Path(pdf_path)
    pdf_bytes = pdf_path.read_bytes()
    # PDF readers accept the %PDF- header anywhere in the first 1024 bytes
    # (some corpus files have a few leading junk bytes), so check the same.
    if b"%PDF-" not in pdf_bytes[:1024]:
        raise RepositoryError(f"{pdf_path.name} is not a PDF (no %PDF- header)")

    doc_hash = hashing.sha256_bytes(pdf_bytes)

    aes_key = aes.generate_key()
    nonce = aes.generate_nonce()
    ciphertext, tag = aes.aes_gcm_encrypt(pdf_bytes, aes_key, nonce)

    if keys is not None:
        private_key, public_key = keys
    else:
        private_key, public_key = load_keys(paths, private_key_password)

    wrapped_key = rsa_keys.wrap_key(aes_key, public_key)
    sig = signature.sign_hash(doc_hash, private_key)

    timestamp = datetime.now(timezone.utc).isoformat()
    bundle = {
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "auth_tag": base64.b64encode(tag).decode("ascii"),
        "doc_hash": doc_hash,
        "signature": base64.b64encode(sig).decode("ascii"),
        "filename": pdf_path.name,
        "timestamp": timestamp,
    }
    payload = json.dumps(bundle).encode("utf-8")

    cover = lsb.generate_cover_image(len(payload))
    stego_img = lsb.embed(cover, payload)

    doc_id = _new_doc_id()
    (paths.encrypted / f"{doc_id}.enc").write_bytes(ciphertext)
    stego_img.save(paths.stego / f"{doc_id}.png")

    manifest = _load_manifest(paths)
    manifest[doc_id] = {
        "filename": pdf_path.name,
        "timestamp": timestamp,
        "page_count": page_count,
        "batch": batch_label,
        "size_bytes": len(pdf_bytes),
    }
    _save_manifest(paths, manifest)

    return doc_id


_BUNDLE_FIELDS = ("wrapped_key", "nonce", "auth_tag", "doc_hash", "signature")


def _read_bundle(stego_path: Path) -> tuple[bytes, dict]:
    """Extract and parse the hidden bundle. Any failure means the stego
    image was damaged or replaced, reported as StegoCorruptError.
    """
    try:
        with Image.open(stego_path) as stego_img:
            payload = lsb.extract(stego_img)
        bundle = json.loads(payload.decode("utf-8"))
        if not isinstance(bundle, dict) or any(k not in bundle for k in _BUNDLE_FIELDS):
            raise ValueError("metadata bundle is missing required fields")
        base64.b64decode(bundle["wrapped_key"], validate=True)
        bytes.fromhex(bundle["doc_hash"])
    except Exception as exc:
        raise StegoCorruptError(f"Stego metadata unreadable (image tampered or corrupted): {exc}") from exc
    return payload, bundle


@dataclass
class VerificationResult:
    doc_id: str
    valid: bool
    hash_match: bool
    signature_valid: bool
    filename: str
    timestamp: str
    recovered_pdf: Optional[bytes] = None
    error: Optional[str] = None


def _verify_or_retrieve(paths: RepoPaths, doc_id: str, private_key_password: Optional[str], want_bytes: bool) -> VerificationResult:
    stego_path, enc_path = _doc_files(paths, doc_id)
    private_key = _load_private_key(paths, private_key_password)
    public_key = _load_public_key(paths)

    try:
        _, bundle = _read_bundle(stego_path)
    except StegoCorruptError as exc:
        # Without a readable bundle there is nothing to decrypt or verify
        # against -- that is itself evidence of tampering, not a crash.
        return VerificationResult(doc_id, False, False, False, "", "", None, str(exc))

    ciphertext = enc_path.read_bytes()

    wrapped_key = base64.b64decode(bundle["wrapped_key"])
    nonce = base64.b64decode(bundle["nonce"])
    tag = base64.b64decode(bundle["auth_tag"])
    sig = base64.b64decode(bundle["signature"])
    doc_hash = bundle["doc_hash"]

    # Signature check is independent of decryption, so it still runs (and
    # can still fail on its own) even if the GCM auth tag check below fails.
    sig_valid = signature.verify_signature(doc_hash, sig, public_key)

    recovered = None
    hash_match = False
    error = None
    try:
        aes_key = rsa_keys.unwrap_key(wrapped_key, private_key)
        # GCM verifies the auth tag as part of decryption -- a mismatched
        # tag raises InvalidTag here, an early tamper signal ahead of the
        # SHA-256 comparison below.
        recovered = aes.aes_gcm_decrypt(ciphertext, aes_key, nonce, tag)
        recomputed_hash = hashing.sha256_bytes(recovered)
        hash_match = recomputed_hash == doc_hash
    except InvalidTag:
        error = "AES-GCM authentication failed: ciphertext has been tampered with"
    except Exception as exc:
        error = f"Decryption failed: {exc}"

    valid = hash_match and sig_valid

    return VerificationResult(
        doc_id=doc_id,
        valid=valid,
        hash_match=hash_match,
        signature_valid=sig_valid,
        filename=bundle.get("filename", ""),
        timestamp=bundle.get("timestamp", ""),
        recovered_pdf=recovered if want_bytes else None,
        error=error,
    )


def verify_document(paths: RepoPaths, doc_id: str, private_key_password: Optional[str] = None) -> VerificationResult:
    return _verify_or_retrieve(paths, doc_id, private_key_password, want_bytes=False)


def retrieve_document(
    paths: RepoPaths, doc_id: str, out_path: Optional[Path] = None, private_key_password: Optional[str] = None
) -> VerificationResult:
    result = _verify_or_retrieve(paths, doc_id, private_key_password, want_bytes=True)
    if result.recovered_pdf is not None:
        if out_path is None:
            out_path = paths.recovered / f"{doc_id}_recovered.pdf"
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(result.recovered_pdf)
    return result


_STEP_NAMES = {
    2: "Unwrap AES key with RSA private key",
    3: "Decrypt ciphertext (AES-256-GCM)",
    4: "Recompute SHA-256 hash",
    5: "Verify RSA-PSS signature",
}


def retrieve_document_steps(paths: RepoPaths, doc_id: str, private_key_password: Optional[str] = None):
    """Step-by-step generator over the exact same operations
    _verify_or_retrieve performs, for live UI visualization -- no crypto
    logic is duplicated, this just yields progress between the same calls.

    Mirrors the real gating precisely: unwrap and decrypt share one
    try/except (a failed unwrap means decrypt never runs), hash recompute
    only happens if decrypt actually produced bytes, and signature
    verification runs unconditionally, independent of decrypt/hash outcome
    -- exactly like _verify_or_retrieve, so a tampered doc still reports a
    real (not faked) signature result. Steps skipped by this gating are
    yielded with status "not_reached", never a fabricated match/mismatch.
    """
    try:
        stego_path, enc_path = _doc_files(paths, doc_id)
    except DocumentNotFoundError as exc:
        yield {"step": 1, "name": "Extract metadata from stego image", "status": "error", "error": str(exc)}
        return

    try:
        private_key = _load_private_key(paths, private_key_password)
    except KeyLoadError as exc:
        yield {"step": 1, "name": "Load repository keys", "status": "error", "error": str(exc)}
        return
    public_key = _load_public_key(paths)

    try:
        payload, bundle = _read_bundle(stego_path)
    except StegoCorruptError as exc:
        yield {"step": 1, "name": "Extract metadata from stego image", "status": "error", "error": str(exc)}
        for n in (2, 3, 4, 5):
            yield {"step": n, "name": _STEP_NAMES[n], "status": "not_reached"}
        yield {"step": "result", "status": "TAMPERED", "recovered_bytes": None}
        return

    yield {
        "step": 1,
        "name": "Extract metadata from stego image",
        "status": "ok",
        "detail": {
            "payload_bytes": len(payload),
            "wrapped_key": bundle["wrapped_key"],
            "nonce": bundle["nonce"],
            "auth_tag": bundle["auth_tag"],
            "doc_hash": bundle["doc_hash"],
            "signature": bundle["signature"],
            "filename": bundle["filename"],
            "timestamp": bundle["timestamp"],
        },
    }

    wrapped_key = base64.b64decode(bundle["wrapped_key"])
    nonce = base64.b64decode(bundle["nonce"])
    tag = base64.b64decode(bundle["auth_tag"])
    sig = base64.b64decode(bundle["signature"])
    doc_hash = bundle["doc_hash"]

    ciphertext = enc_path.read_bytes()

    aes_key = None
    try:
        aes_key = rsa_keys.unwrap_key(wrapped_key, private_key)
    except Exception as exc:
        yield {"step": 2, "name": "Unwrap AES key with RSA private key", "status": "error", "error": str(exc)}
    else:
        yield {
            "step": 2,
            "name": "Unwrap AES key with RSA private key",
            "status": "ok",
            "detail": {"aes_key_bytes": len(aes_key)},
        }

    recovered = None
    if aes_key is None:
        yield {"step": 3, "name": "Decrypt ciphertext (AES-256-GCM)", "status": "not_reached"}
    else:
        try:
            # GCM verifies the auth tag as part of decryption -- a
            # mismatched tag raises InvalidTag here, an early tamper
            # signal ahead of the SHA-256 comparison below.
            recovered = aes.aes_gcm_decrypt(ciphertext, aes_key, nonce, tag)
        except InvalidTag:
            yield {
                "step": 3,
                "name": "Decrypt ciphertext (AES-256-GCM)",
                "status": "error",
                "error": "AES-GCM authentication failed: ciphertext has been tampered with",
            }
        except Exception as exc:
            yield {"step": 3, "name": "Decrypt ciphertext (AES-256-GCM)", "status": "error", "error": f"Decryption failed: {exc}"}
        else:
            yield {
                "step": 3,
                "name": "Decrypt ciphertext (AES-256-GCM)",
                "status": "ok",
                "detail": {"recovered_bytes": len(recovered)},
            }

    hash_match = False
    if recovered is None:
        yield {
            "step": 4,
            "name": "Recompute SHA-256 hash",
            "status": "not_reached",
            "detail": {"stored": doc_hash},
        }
    else:
        recomputed_hash = hashing.sha256_bytes(recovered)
        hash_match = recomputed_hash == doc_hash
        yield {
            "step": 4,
            "name": "Recompute SHA-256 hash",
            "status": "ok" if hash_match else "error",
            "detail": {"computed": recomputed_hash, "stored": doc_hash, "match": hash_match},
        }

    # Runs unconditionally, independent of decrypt/hash outcome -- same as
    # _verify_or_retrieve, so this can genuinely report "valid" even when
    # earlier steps failed (it's the ciphertext that was tampered with,
    # not the signature over the original hash).
    sig_valid = signature.verify_signature(doc_hash, sig, public_key)
    yield {
        "step": 5,
        "name": "Verify RSA-PSS signature",
        "status": "ok" if sig_valid else "error",
        "detail": {"valid": sig_valid},
    }

    valid = hash_match and sig_valid
    yield {
        "step": "result",
        "status": "VALID" if valid else "TAMPERED",
        "recovered_bytes": len(recovered) if recovered is not None else None,
    }


def list_documents(paths: RepoPaths) -> dict:
    return _load_manifest(paths)


def tamper_document(paths: RepoPaths, doc_id: str) -> None:
    """Dev/demo utility: flip a byte in the ciphertext to prove tamper detection works."""
    _, enc_path = _doc_files(paths, doc_id)
    data = bytearray(enc_path.read_bytes())
    if not data:
        raise RepositoryError("Encrypted file is empty, cannot tamper")
    data[0] ^= 0xFF
    enc_path.write_bytes(bytes(data))
