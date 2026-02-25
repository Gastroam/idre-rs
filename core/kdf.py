"""Canonical KDF primitives for IDRE protocol.

All key-derivation, salt-derivation, and chain-hash functions MUST use
these helpers to avoid ambiguous-concat attacks.

Design rules:
- Every part is length-prefixed exactly once via encode_bytes().
- kdf() concatenates domain + length-prefixed parts, then SHA-256.
- Domain tags are bare bytes (NOT length-prefixed) — they are compile-time constants.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Union


def encode_u64(x: int) -> bytes:
    """Encode a 64-bit unsigned integer as 8 bytes, big-endian."""
    return struct.pack(">Q", int(x) & 0xFFFFFFFFFFFFFFFF)


def encode_u32(x: int) -> bytes:
    """Encode a 32-bit unsigned integer as 4 bytes, big-endian."""
    return struct.pack(">I", int(x) & 0xFFFFFFFF)


def encode_bytes(b: Union[bytes, bytearray]) -> bytes:
    """Length-prefix a byte string: [u32 len][data]."""
    b = bytes(b)
    return struct.pack(">I", len(b)) + b


def encode_str(s: str) -> bytes:
    """Encode a UTF-8 string as length-prefixed bytes."""
    return encode_bytes(s.encode("utf-8"))


def kdf(domain: bytes, *parts: bytes) -> bytes:
    """Canonical domain-separated KDF.

    H = SHA-256(domain || encode_bytes(p0) || encode_bytes(p1) || ...)

    - `domain` is a bare tag (e.g. b"IDRE/SALT/v1"). NOT length-prefixed.
    - Each `part` is length-prefixed exactly once inside this function.
      Callers pass raw bytes — do NOT pre-encode.
    """
    h = hashlib.sha256()
    h.update(bytes(domain))
    for p in parts:
        h.update(encode_bytes(p))
    return h.digest()
