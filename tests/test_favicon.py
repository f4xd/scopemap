from __future__ import annotations

import base64
import hashlib

import pytest

from scopemap.favicon import favicon_mmh3, hash_favicon, murmur3_32

# Published test vectors for MurmurHash3 x86_32. The implementation was also
# compared with the reference C library on several hundred random inputs.
VECTORS = [
    (b"", 0x00000000, 0x00000000),
    (b"", 0x00000001, 0x514E28B7),
    (b"", 0xFFFFFFFF, 0x81F16F39),
    (b"test", 0x00000000, 0xBA6BD213),
    (b"test", 0x9747B28C, 0x704B81DC),
    (b"Hello, world!", 0x00000000, 0xC0363E43),
    (b"Hello, world!", 0x9747B28C, 0x24884CBA),
    (b"The quick brown fox jumps over the lazy dog", 0x00000000, 0x2E4FF723),
    (b"The quick brown fox jumps over the lazy dog", 0x9747B28C, 0x2FA826CD),
]


@pytest.mark.parametrize(("data", "seed", "expected"), VECTORS)
def test_murmur3_vectors(data: bytes, seed: int, expected: int) -> None:
    assert murmur3_32(data, seed) == expected


def test_every_tail_length_is_handled() -> None:
    values = {murmur3_32(b"abcdefgh"[:size]) for size in range(9)}
    assert len(values) == 9


def test_favicon_hash_is_signed_and_uses_mime_base64() -> None:
    icon = bytes(range(256)) * 100
    assert favicon_mmh3(icon) == 1862478828
    assert favicon_mmh3(b"") == 0
    # The value is the hash of the base64 text with its line breaks.
    assert favicon_mmh3(icon) == _signed(murmur3_32(base64.encodebytes(icon)))
    assert any(favicon_mmh3(bytes([n]) * 64) < 0 for n in range(64))


def _signed(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def test_hash_favicon_record() -> None:
    icon = b"\x00\x00\x01\x00" + b"\x10" * 60
    record = hash_favicon("https://www.example.com/favicon.ico", icon)
    assert record.to_json() == {
        "url": "https://www.example.com/favicon.ico",
        "mmh3": favicon_mmh3(icon),
        "sha256": hashlib.sha256(icon).hexdigest(),
        "bytes": 64,
    }
