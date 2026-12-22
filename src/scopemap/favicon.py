"""Favicon hashing.

The 32-bit MurmurHash3 of the base64 text of an icon is the value favicon
search engines index, so it is the form that lets a host be matched against
others. It is implemented here to avoid a compiled dependency for forty lines.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

_MASK = 0xFFFFFFFF
_C1 = 0xCC9E2D51
_C2 = 0x1B873593


def _rotl(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & _MASK


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3, x86 32-bit variant, as an unsigned integer."""
    h = seed & _MASK
    length = len(data)
    body = length - (length & 3)
    for offset in range(0, body, 4):
        k = int.from_bytes(data[offset : offset + 4], "little")
        k = _rotl((k * _C1) & _MASK, 15)
        k = (k * _C2) & _MASK
        h = _rotl(h ^ k, 13)
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[body:]
    if tail:
        k = int.from_bytes(tail, "little")
        k = _rotl((k * _C1) & _MASK, 15)
        k = (k * _C2) & _MASK
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h


@dataclass(frozen=True, slots=True)
class Favicon:
    url: str
    mmh3: int
    sha256: str
    size: int

    def to_json(self) -> dict[str, object]:
        return {"url": self.url, "mmh3": self.mmh3, "sha256": self.sha256, "bytes": self.size}


def favicon_mmh3(data: bytes) -> int:
    """Signed 32-bit MurmurHash3 of the icon's base64 text (76-column lines, as MIME writes it)."""
    value = murmur3_32(base64.encodebytes(data))
    return value - 0x100000000 if value & 0x80000000 else value


def hash_favicon(url: str, data: bytes) -> Favicon:
    return Favicon(
        url=url,
        mmh3=favicon_mmh3(data),
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
    )
