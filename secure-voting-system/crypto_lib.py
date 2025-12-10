"""RSA blind signature primitives implemented with explicit math operations."""
from __future__ import annotations

import math
import secrets
from typing import Tuple

from utils import generate_prime, hash_message_to_int, mod_inverse


class RSAAuthority:
    """Simulates an authority (e.g., election commission) that signs blinded votes."""

    def __init__(self, bits: int = 1024) -> None:
        if bits < 512:
            raise ValueError("RSA key size too small; use at least 512 bits for this demo")
        self.e = 65537
        self.p = generate_prime(bits // 2)
        self.q = generate_prime(bits - bits // 2)
        self.n = self.p * self.q
        self.phi = (self.p - 1) * (self.q - 1)
        if math.gcd(self.e, self.phi) != 1:
            # Regenerate primes if e is not coprime with phi.
            self.__init__(bits)
            return
        self.d = mod_inverse(self.e, self.phi)
        self.public_key: Tuple[int, int] = (self.e, self.n)
        self.private_key: Tuple[int, int] = (self.d, self.n)

    def sign_blinded_message(self, blinded_msg: int) -> int:
        """Sign a blinded message M' to produce S' = (M')^d mod n."""
        if not isinstance(blinded_msg, int):
            raise TypeError("blinded_msg must be an int")
        return pow(blinded_msg, self.d, self.n)


class BlindSignatureClient:
    """Represents a voter who blinds messages and verifies signatures."""

    @staticmethod
    def blind_message(message: str, pub_key: Tuple[int, int]) -> tuple[int, int]:
        e, n = pub_key
        m = hash_message_to_int(message) % n
        while True:
            r = secrets.randbelow(n - 2) + 2  # avoid 0/1
            if math.gcd(r, n) == 1:
                break
        blinded = (m * pow(r, e, n)) % n
        return blinded, r

    @staticmethod
    def unblind_signature(blinded_sig: int, r: int, pub_key: Tuple[int, int]) -> int:
        _, n = pub_key
        r_inv = mod_inverse(r, n)
        return (blinded_sig * r_inv) % n

    @staticmethod
    def verify_signature(message: str, signature: int, pub_key: Tuple[int, int]) -> bool:
        e, n = pub_key
        m = hash_message_to_int(message) % n
        check = pow(signature, e, n)
        return m == check
