"""Utility helpers for cryptographic primitives and blockchain simulation.

This module avoids high-level crypto dependencies to keep the math visible.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any

# Small set of low primes for trial division before Miller-Rabin
_SMALL_PRIMES = [
    3,
    5,
    7,
    11,
    13,
    17,
    19,
    23,
    29,
    31,
    37,
    41,
]


def sha256_hex(data: Any) -> str:
    """Return SHA-256 hex digest for a string or bytes input."""
    if isinstance(data, str):
        data_bytes = data.encode("utf-8")
    elif isinstance(data, bytes):
        data_bytes = data
    else:
        data_bytes = str(data).encode("utf-8")
    return hashlib.sha256(data_bytes).hexdigest()


def hash_message_to_int(message: str) -> int:
    """Hash a message with SHA-256 and interpret the digest as a big-endian int."""
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    return int.from_bytes(digest, "big")


def mod_inverse(a: int, n: int) -> int:
    """Compute modular inverse using pow when available, else extended Euclid."""
    try:
        return pow(a, -1, n)
    except ValueError:
        # Fallback for completeness; should rarely be hit for valid inputs.
        t, new_t = 0, 1
        r, new_r = n, a % n
        while new_r != 0:
            q = r // new_r
            t, new_t = new_t, t - q * new_t
            r, new_r = new_r, r - q * new_r
        if r > 1:
            raise ValueError("Inverse does not exist")
        if t < 0:
            t = t + n
        return t


def _decompose(n: int) -> tuple[int, int]:
    """Return (s, d) such that n - 1 == (2**s) * d with d odd."""
    s = 0
    d = n - 1
    while d % 2 == 0:
        s += 1
        d //= 2
    return s, d


def is_probable_prime(n: int, rounds: int = 8) -> bool:
    """Miller-Rabin primality test with small-prime prefilter."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for prime in _SMALL_PRIMES:
        if n % prime == 0:
            return n == prime
    s, d = _decompose(n)
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # in [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        skip_round = False
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                skip_round = True
                break
        if skip_round:
            continue
        return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a probable prime of the requested bit length."""
    if bits < 16:
        raise ValueError("Prime size too small; use at least 16 bits")
    while True:
        candidate = secrets.randbits(bits)
        # Force top and bottom bits to ensure size and oddness.
        candidate |= (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def timestamp() -> float:
    """Return the current UNIX timestamp as float seconds."""
    return time.time()


def serialize_block_payload(payload: dict[str, Any]) -> str:
    """Deterministically serialize a block payload for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))
