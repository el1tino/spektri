"""Identifiers: UUIDv7 (RFC 9562) for runs and observations, stable keys for findings."""

from __future__ import annotations

import hashlib
import os
import time
import uuid


def uuid7() -> str:
    """Return a time-ordered UUIDv7 string.

    Python 3.14 has ``uuid.uuid7``; this is a small RFC 9562 implementation for 3.12/3.13.
    """
    unix_ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(os.urandom(10), "big")
    value = (unix_ms & ((1 << 48) - 1)) << 80
    value |= 0x7 << 76  # version 7
    value |= ((rand >> 62) & 0xFFF) << 64  # rand_a, 12 bits
    value |= 0b10 << 62  # RFC 9562 variant
    value |= rand & ((1 << 62) - 1)  # rand_b, 62 bits
    return str(uuid.UUID(int=value))


def stable_key(*parts: str) -> str:
    """A deterministic short key, used to track the same finding across runs."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return digest[:20]
