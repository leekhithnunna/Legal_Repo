"""Hand-rolled LSB steganography: hide a length-prefixed payload in the
least-significant bit of every RGB channel of a cover image.

Layout in the bitstream (MSB-first): a 32-bit big-endian length header
(number of payload bytes) followed by the payload bytes themselves. The
header lets extraction know exactly where the payload ends without
scanning for a delimiter.
"""
from __future__ import annotations

import numpy as np
from PIL import Image

HEADER_BITS = 32  # 4-byte big-endian payload length prefix
MIN_COVER_SIDE = 512


def capacity_bytes(image: Image.Image) -> int:
    """Maximum payload (in bytes) that can be embedded in this image."""
    width, height = image.size
    total_bits = width * height * 3
    return max(0, (total_bits - HEADER_BITS) // 8)


def generate_cover_image(min_payload_bytes: int, side: int = MIN_COVER_SIDE, seed: int | None = None) -> Image.Image:
    """Generate a smooth two-color gradient cover image ("repository seal")
    with enough LSB capacity to hold min_payload_bytes, growing the canvas
    if needed.

    LSB capacity depends only on pixel count, not on how compressible the
    cover looks, so a smooth gradient carries the same payload as a noisy
    one. An earlier per-pixel-random-noise version of this cover PNG-
    compressed to ~650KB; this gradient version compresses to ~2KB --
    roughly 300x smaller on disk with no change in capacity or security,
    which matters at repository scale (tens of thousands of documents).
    """
    while ((side * side * 3) - HEADER_BITS) // 8 < min_payload_bytes:
        side *= 2

    rng = np.random.default_rng(seed)
    color_a = rng.integers(40, 160, size=3).astype(np.float32)
    color_b = rng.integers(40, 160, size=3).astype(np.float32)
    t = np.linspace(0.0, 1.0, side, dtype=np.float32)[:, None]
    row = color_a[None, :] * (1 - t) + color_b[None, :] * t  # (side, 3)
    arr = np.broadcast_to(row[None, :, :], (side, side, 3)).astype(np.uint8).copy()
    return Image.fromarray(arr)


def embed(cover: Image.Image, payload: bytes) -> Image.Image:
    """Return a new image with `payload` embedded in the LSBs of `cover`."""
    img = cover.convert("RGB")
    arr = np.array(img)  # (H, W, 3) uint8, copy owned by numpy

    header = len(payload).to_bytes(4, "big")
    data = header + payload
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))

    flat = arr.reshape(-1)
    if bits.size > flat.size:
        raise ValueError(
            f"Cover image too small for payload: need {bits.size} channel slots, "
            f"have {flat.size} (payload={len(payload)} bytes)"
        )

    flat[: bits.size] = (flat[: bits.size] & 0xFE) | bits
    return Image.fromarray(arr)


def extract(stego: Image.Image) -> bytes:
    """Recover the payload bytes previously embedded by `embed`."""
    img = stego.convert("RGB")
    arr = np.array(img)
    flat_bits = (arr.reshape(-1) & 1).astype(np.uint8)

    length = int.from_bytes(np.packbits(flat_bits[:HEADER_BITS]).tobytes(), "big")

    payload_bits = flat_bits[HEADER_BITS : HEADER_BITS + length * 8]
    if payload_bits.size < length * 8:
        raise ValueError("Stego image is truncated or corrupted: not enough bits for declared payload length")

    return np.packbits(payload_bits).tobytes()
