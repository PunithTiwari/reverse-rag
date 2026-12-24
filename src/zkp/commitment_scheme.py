"""
src/zkp/commitment_scheme.py
=============================
SHA3-256 hash commitment scheme for the audit log.

This is a hash commitment, not a zero-knowledge proof system.

What Is a Commitment Scheme?
-----------------------------
A commitment scheme allows a prover to:
1. COMMIT to a value (produce C = Commit(v, r)) without revealing v
2. Later OPEN the commitment (reveal v and r) to allow verification

Properties:
  - Hiding:  C reveals no information about v (computationally or perfectly,
             depending on the scheme)
  - Binding: Prover cannot find (v', r') ≠ (v, r) such that Commit(v', r') = C

Our Construction
----------------
  C = SHA3-256(r || v)
  where:
    r = 32-byte random salt (chosen fresh per commitment)
    v = the committed value (bytes)

This is a computationally hiding and binding commitment
under the random oracle model (SHA3-256 as RO).

Use in This System
------------------
Before a prompt leaves the local machine it is scanned for known PII
patterns. If none match, a commitment to the prompt is logged. This records
which prompt passed the scan. It does not prove that the prompt has no PII.

Opening a commitment needs the payload and its salt. The pipeline does not
save the salt yet, so logged commitments cannot be opened later. The log also
holds an unsalted hash of the payload, which lets someone confirm a guess.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import time
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class Commitment:
    """
    A cryptographic commitment to a value.

    Attributes
    ----------
    digest      : SHA3-256(salt || value) — safe to log and share publicly
    salt        : 32-byte random salt — must be kept secret until opening
    value_hash  : SHA-256 of the value for cross-reference (not the commitment)
    label       : Human-readable label for audit purposes
    timestamp   : Unix timestamp of commitment creation
    """
    digest: str          # hex-encoded SHA3-256
    salt: bytes          # 32-byte secret salt (reveal only when opening)
    value_hash: str      # hex SHA-256 of value (for correlation, not the commitment)
    label: str = ""
    timestamp: float = 0.0

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = time.time()

    def public_record(self) -> dict:
        """
        Return fields safe for public audit logging.
        Does NOT include the salt (that would break hiding).
        """
        return {
            "commitment_digest": self.digest,
            "value_hash": self.value_hash,
            "label": self.label,
            "timestamp": self.timestamp,
            "algorithm": "SHA3-256(salt||value)",
        }

    def opening_record(self) -> dict:
        """
        Return all fields needed to verify the commitment.
        Only reveal this when proving correctness.
        """
        return {
            **self.public_record(),
            "salt_hex": self.salt.hex(),
        }


@dataclass
class VerificationResult:
    """Result of a commitment verification."""
    valid: bool
    commitment_digest: str
    recomputed_digest: str
    label: str
    error: Optional[str] = None

    @property
    def is_tampered(self) -> bool:
        return not self.valid


# ── Scheme ────────────────────────────────────────────────────────────────────

class CommitmentScheme:
    """
    SHA3-256 hash commitment scheme.

    Usage
    -----
    >>> scheme = CommitmentScheme()
    >>> commitment = scheme.commit(b"masked query payload", label="query_001")
    >>> # Log commitment.public_record() — safe to persist
    >>> # Later, to verify:
    >>> result = scheme.verify(b"masked query payload", commitment)
    >>> print(result.valid)
    True
    """

    HASH_ALGORITHM = "sha3_256"

    @staticmethod
    def _compute(value: bytes, salt: bytes) -> str:
        """Compute SHA3-256(salt || value) and return hex digest."""
        h = hashlib.new(CommitmentScheme.HASH_ALGORITHM)
        h.update(salt)
        h.update(value)
        return h.hexdigest()

    @staticmethod
    def _value_fingerprint(value: bytes) -> str:
        """Compute SHA-256 fingerprint of value (for cross-reference, not hiding)."""
        return hashlib.sha256(value).hexdigest()[:32]

    def commit(
        self,
        value: bytes,
        label: str = "",
        salt: Optional[bytes] = None,
    ) -> Commitment:
        """
        Commit to a value.

        Parameters
        ----------
        value : The secret value to commit to (e.g. a query payload)
        label : Human-readable identifier (e.g. 'query_session_001')
        salt  : Optional fixed salt (for testing). In production, always None.

        Returns
        -------
        Commitment object. Store public_record() in audit log.
        Keep the full Commitment object to enable future opening/verification.
        """
        effective_salt = salt if salt is not None else secrets.token_bytes(32)
        digest = self._compute(value, effective_salt)
        fingerprint = self._value_fingerprint(value)

        commitment = Commitment(
            digest=digest,
            salt=effective_salt,
            value_hash=fingerprint,
            label=label,
            timestamp=time.time(),
        )

        logger.debug(
            f"CommitmentScheme: Committed label={label!r}, "
            f"digest={digest[:16]}..., value_len={len(value)}"
        )

        return commitment

    def verify(
        self,
        value: bytes,
        commitment: Commitment,
    ) -> VerificationResult:
        """
        Verify that a commitment opens correctly to the given value.

        Parameters
        ----------
        value      : The value claimed to have been committed
        commitment : The Commitment object (must include salt)

        Returns
        -------
        VerificationResult indicating whether the commitment is valid
        """
        recomputed = self._compute(value, commitment.salt)
        valid = recomputed == commitment.digest

        if not valid:
            logger.warning(
                f"CommitmentScheme: VERIFICATION FAILED for label={commitment.label!r}. "
                f"Expected={commitment.digest[:16]}..., "
                f"Got={recomputed[:16]}..."
            )
        else:
            logger.debug(
                f"CommitmentScheme: Verified label={commitment.label!r} ✓"
            )

        return VerificationResult(
            valid=valid,
            commitment_digest=commitment.digest,
            recomputed_digest=recomputed,
            label=commitment.label,
        )

    def batch_commit(
        self,
        values: list[bytes],
        label_prefix: str = "batch",
    ) -> list[Commitment]:
        """Commit to a list of values with auto-indexed labels."""
        return [
            self.commit(v, label=f"{label_prefix}_{i:04d}")
            for i, v in enumerate(values)
        ]
