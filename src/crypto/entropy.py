"""Shannon entropy: a deterministic, mathematical measure of how close a
byte sequence is to uniform randomness (max 8.0 bits/byte). Used to prove
confidentiality quantitatively -- a well-encrypted file's bytes should be
statistically indistinguishable from noise, unlike a structured PDF.
"""
import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy
