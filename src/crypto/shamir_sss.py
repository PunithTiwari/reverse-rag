"""
src/crypto/shamir_sss.py
=========================
Shamir's Secret Sharing (k-of-n threshold scheme) over GF(2^127 - 1).

Status: built and tested as a module. The pipeline does not call it yet.

Mathematical Foundation
-----------------------
A degree-(k-1) polynomial f(x) over GF(p) is constructed such that:
  f(0) = secret
  f(1), f(2), ..., f(n) are the shares

Any k shares allow exact reconstruction via Lagrange interpolation.
Any (k-1) or fewer share values reveal *zero information* about the secret.
Each SecretShare object also carries share_id, a truncated hash of the secret.

256-bit Secret Handling
-----------------------
The Mersenne prime p = 2^127 - 1 holds values up to 127 bits.
A 256-bit key is split into 3 chunks of ≤126 bits each:
  chunk0 = secret & (2^126 - 1)         → bits 0..125
  chunk1 = (secret >> 126) & (2^126-1)  → bits 126..251
  chunk2 = secret >> 252                 → bits 252..255 (4 bits max)

Each chunk is shared independently with the same (k,n) parameters.
All 3 chunk-share lists are required for reconstruction.

Reference: Shamir, A. (1979). "How to share a secret." CACM 22(11), 612-613.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from dataclasses import dataclass
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Constants ────────────────────────────────────────────────────────────────

PRIME_127 = (2**127) - 1   # Mersenne prime — certified prime, efficient arithmetic
CHUNK_BITS = 126            # Safe chunk size: 126-bit chunks always fit in PRIME_127
NUM_CHUNKS = 3              # 3 chunks of 126 bits cover 256-bit secrets (3×126 = 378 ≥ 256)


# ── Core Polynomial Operations ───────────────────────────────────────────────

def _poly_eval(coefficients: List[int], x: int, prime: int) -> int:
    """
    Evaluate polynomial at x using Horner's method mod prime.
    coefficients[0] is the constant term (the secret chunk).
    Time complexity: O(k) modular multiplications.
    """
    result = 0
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % prime
    return result


def _lagrange_interpolate(shares: List[Tuple[int, int]], x: int, prime: int) -> int:
    """
    Reconstruct f(x) from k shares using Lagrange interpolation over GF(prime).

      f(x) = Σᵢ yᵢ · Πⱼ≠ᵢ (x - xⱼ) / (xᵢ - xⱼ)   (all mod prime)

    Division uses Fermat's little theorem:  a⁻¹ ≡ a^(p-2) mod p
    """
    result = 0
    for i, (xi, yi) in enumerate(shares):
        numerator = denominator = 1
        for j, (xj, _) in enumerate(shares):
            if i == j:
                continue
            numerator   = (numerator   * (x - xj)) % prime
            denominator = (denominator * (xi - xj)) % prime
        inv_denom = pow(denominator, prime - 2, prime)   # Fermat inverse
        result = (result + yi * numerator * inv_denom) % prime
    return result


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class SecretShare:
    """
    A single share produced by a Shamir split.

    Attributes
    ----------
    index       : Share x-coordinate (1..n, never 0)
    value       : Share y-value in GF(prime)
    prime       : Field prime (must match all shares in a set)
    chunk_index : Which 126-bit chunk this share belongs to (0, 1, or 2)
    share_id    : Truncated SHA-256 of the secret, linking shares of the same secret
    """
    index: int
    value: int
    prime: int
    chunk_index: int = 0
    share_id: str = ""

    def to_hex(self) -> str:
        """Compact hex encoding: index:chunk:value"""
        return f"{self.index:04x}:{self.chunk_index:02x}:{self.value:032x}"

    @classmethod
    def from_hex(cls, hex_str: str, prime: int = PRIME_127, share_id: str = "") -> "SecretShare":
        parts = hex_str.split(":")
        if len(parts) != 3:
            raise ValueError(f"Invalid share hex format: {hex_str!r}")
        return cls(
            index=int(parts[0], 16),
            chunk_index=int(parts[1], 16),
            value=int(parts[2], 16),
            prime=prime,
            share_id=share_id,
        )


# ── Internal Chunk Helpers ────────────────────────────────────────────────────

def _secret_to_chunks(secret: bytes) -> Tuple[int, int, int]:
    """
    Split a ≤32-byte secret into 3 chunks of ≤126 bits, all < PRIME_127.

    Layout:
      chunk0 = bits [0..125]
      chunk1 = bits [126..251]
      chunk2 = bits [252..255]  (≤4 bits for a 256-bit secret)
    """
    secret_int = int.from_bytes(secret.ljust(32, b'\x00'), 'big')
    mask = (1 << CHUNK_BITS) - 1
    c0 = secret_int & mask
    c1 = (secret_int >> CHUNK_BITS) & mask
    c2 = secret_int >> (CHUNK_BITS * 2)
    assert c0 < PRIME_127, f"chunk0 {c0} >= prime"
    assert c1 < PRIME_127, f"chunk1 {c1} >= prime"
    assert c2 < PRIME_127, f"chunk2 {c2} >= prime"
    return c0, c1, c2


def _chunks_to_secret(c0: int, c1: int, c2: int, length: int = 32) -> bytes:
    """Recombine 3 chunks into original secret bytes."""
    secret_int = c0 | (c1 << CHUNK_BITS) | (c2 << (CHUNK_BITS * 2))
    return secret_int.to_bytes(length, 'big')


# ── Main API ──────────────────────────────────────────────────────────────────

class ShamirSSS:
    """
    Shamir's Secret Sharing — k-of-n threshold key protection.

    Supports secrets up to 256 bits via automatic 3-chunk splitting.

    Usage
    -----
    >>> import os
    >>> sss = ShamirSSS(k=3, n=5)
    >>> key = os.urandom(32)
    >>> shares = sss.split(key)          # List of 3 share lists, n shares each
    >>> recovered = sss.reconstruct(shares)  # Uses first k shares of each chunk
    >>> assert recovered == key
    """

    def __init__(self, k: int = 3, n: int = 5, prime: int = PRIME_127) -> None:
        """
        Parameters
        ----------
        k     : Minimum shares for reconstruction (threshold)
        n     : Total shares to generate
        prime : GF prime (default: 2^127 - 1)
        """
        if k < 2:
            raise ValueError("k must be at least 2")
        if k > n:
            raise ValueError(f"Threshold k={k} > total shares n={n}")
        if n > 254:
            raise ValueError("Max 254 shares (x-coordinates 1..254)")

        self.k = k
        self.n = n
        self.prime = prime
        logger.info(f"ShamirSSS: {k}-of-{n} scheme, GF(2^127-1)")

    def _split_chunk(self, chunk_val: int, chunk_index: int, share_id: str) -> List[SecretShare]:
        """Generate n shares for one 126-bit chunk value."""
        assert chunk_val < self.prime, f"chunk_val {chunk_val} >= prime"

        # Random degree-(k-1) polynomial: f(0) = chunk_val
        coefficients = [chunk_val] + [
            secrets.randbelow(self.prime) for _ in range(self.k - 1)
        ]

        shares = [
            SecretShare(
                index=i,
                value=_poly_eval(coefficients, i, self.prime),
                prime=self.prime,
                chunk_index=chunk_index,
                share_id=share_id,
            )
            for i in range(1, self.n + 1)
        ]

        # Overwrite polynomial coefficients (best-effort memory clearing)
        coefficients[:] = [0] * len(coefficients)
        return shares

    def split(self, secret: bytes) -> List[List[SecretShare]]:
        """
        Split a secret (up to 32 bytes) into n share sets across 3 chunks.

        Returns
        -------
        List of 3 share lists. Each list has n SecretShare objects.
        You need k shares from each list to reconstruct.
        All 3 lists are required for full reconstruction.
        """
        if len(secret) > 32:
            raise ValueError(f"Secret too large: {len(secret)} bytes (max 32)")

        share_id = hashlib.sha256(secret).hexdigest()[:16]
        c0, c1, c2 = _secret_to_chunks(secret)

        share_lists = [
            self._split_chunk(c0, chunk_index=0, share_id=share_id),
            self._split_chunk(c1, chunk_index=1, share_id=share_id),
            self._split_chunk(c2, chunk_index=2, share_id=share_id),
        ]

        logger.info(
            f"ShamirSSS: Split {len(secret)*8}-bit secret → "
            f"{self.n} shares × 3 chunks, threshold k={self.k}, "
            f"share_id={share_id}"
        )
        return share_lists

    def reconstruct(
        self,
        share_lists: List[List[SecretShare]],
        secret_length: int = 32,
    ) -> bytes:
        """
        Reconstruct a secret from k-or-more shares per chunk.

        Parameters
        ----------
        share_lists   : List of 3 share lists (one per chunk).
                        Each list needs at least k SecretShare objects.
        secret_length : Byte length of original secret (default 32)

        Returns
        -------
        Reconstructed secret bytes
        """
        if len(share_lists) != NUM_CHUNKS:
            raise ValueError(
                f"Expected {NUM_CHUNKS} chunk share lists, got {len(share_lists)}"
            )

        chunks = []
        for ci, share_list in enumerate(share_lists):
            if len(share_list) < self.k:
                raise ValueError(
                    f"Chunk {ci}: need ≥{self.k} shares, got {len(share_list)}"
                )
            xy = [(s.index, s.value) for s in share_list[:self.k]]
            chunk_val = _lagrange_interpolate(xy, x=0, prime=self.prime)
            chunks.append(chunk_val)

        secret = _chunks_to_secret(*chunks, length=secret_length)
        logger.info(
            f"ShamirSSS: Reconstructed {secret_length*8}-bit secret "
            f"from {len(share_lists[0])} shares per chunk"
        )
        return secret

    def verify_shares(self, share_lists: List[List[SecretShare]]) -> bool:
        """
        Check that all shares within a set have the same share_id.
        This does not check that the share values are correct.
        """
        for ci, share_list in enumerate(share_lists):
            ids = {s.share_id for s in share_list}
            if len(ids) > 1:
                logger.error(f"ShamirSSS: Chunk {ci} has inconsistent share_ids: {ids}")
                return False
        return True

    def split_and_encode(self, secret: bytes) -> List[List[str]]:
        """Split and encode all shares as hex strings for safe storage/transport."""
        share_lists = self.split(secret)
        return [[s.to_hex() for s in sl] for sl in share_lists]

    def decode_and_reconstruct(self, hex_share_lists: List[List[str]]) -> bytes:
        """Decode hex strings and reconstruct secret."""
        share_lists = [
            [SecretShare.from_hex(h, self.prime) for h in hl]
            for hl in hex_share_lists
        ]
        return self.reconstruct(share_lists)
