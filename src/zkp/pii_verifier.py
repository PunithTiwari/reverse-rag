"""
src/zkp/pii_verifier.py
========================
Pre-send PII pattern check with a hash commitment for the audit log.

The Role of This Module in the Pipeline
----------------------------------------
Just before any payload is sent to an external LLM API, this module:

1. Scans the payload for known PII patterns (residual PII after masking)
2. Generates a hash commitment to the payload if no pattern matches
3. Stores the commitment in the audit log
4. Returns a clearance record OR raises a PrivacyViolationError

This creates an audit record:
  "On [timestamp], payload [hash] matched none of the patterns before dispatch"

What the record does and does not show:
  - The payload content is not stored, only hashes of it
  - A payload produced later can be compared with the logged hash
  - It is not a zero-knowledge proof and does not prove that no PII was missed
  - The log is not signed or chained, so edits to it are not detectable

Residual PII Risk
-----------------
The masking engine may miss novel PII patterns (new formats, obfuscated data).
This verifier is a second check with its own seven patterns. It does not look
for names, phone numbers or addresses, so it will not catch those if the
masking misses them. It also matches phrases such as "SSN" and "date of birth"
after the values are masked, so some safe prompts are blocked.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import List, Optional

from .commitment_scheme import Commitment, CommitmentScheme

logger = logging.getLogger(__name__)


# ── PII Verification Patterns ────────────────────────────────────────────────
# A smaller set than the masking engine's, plus three phrase patterns.
# Any match here triggers a block in strict mode.

_VERIFICATION_PATTERNS = [
    # Structural PII — high confidence
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),         "SSN_FORMAT"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "IBAN_FORMAT"),
    (re.compile(r"\b(?:\d[ -]?){15,16}\b"),           "CREDIT_CARD"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", re.I), "EMAIL_ADDRESS"),
    # Explicit PII keywords — context-dependent but high risk
    (re.compile(r"\bssn\b", re.I),                    "SSN_KEYWORD"),
    (re.compile(r"\bpassport\s*(?:no|number|#)", re.I), "PASSPORT_REF"),
    (re.compile(r"\bdate\s+of\s+birth\b", re.I),      "DOB_REFERENCE"),
]


# ── Exceptions ────────────────────────────────────────────────────────────────

class PrivacyViolationError(Exception):
    """
    Raised when a payload fails PII verification.

    Attributes
    ----------
    violations  : List of detected PII pattern names
    payload_hash: SHA-256 of the blocked payload (for audit log)
    """
    def __init__(
        self,
        violations: List[str],
        payload_hash: str,
        message: str = "",
    ) -> None:
        self.violations = violations
        self.payload_hash = payload_hash
        super().__init__(
            message or
            f"PII detected in payload {payload_hash[:12]}...: {violations}. "
            f"Payload blocked from external dispatch."
        )


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class VerifiedClearance:
    """
    A record that a payload matched none of the PII patterns. It is not signed.

    Attributes
    ----------
    payload_hash    : SHA-256 of the cleared payload
    commitment      : Hash commitment to the payload (for audit)
    timestamp       : Unix time of clearance
    session_id      : Pipeline session identifier
    patterns_checked: Count of patterns that were verified against
    """
    payload_hash: str
    commitment: Commitment
    timestamp: float = field(default_factory=time.time)
    session_id: str = ""
    patterns_checked: int = 0

    def to_audit_record(self) -> dict:
        """Generate audit log entry — no payload content included."""
        return {
            "event": "PII_VERIFICATION_PASSED",
            "payload_hash": self.payload_hash,
            "commitment": self.commitment.public_record(),
            "patterns_checked": self.patterns_checked,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
        }


# ── Verifier ─────────────────────────────────────────────────────────────────

class PIIVerifier:
    """
    Pre-send PII pattern check with a hash commitment.

    Usage
    -----
    >>> verifier = PIIVerifier(session_id="session_abc123")
    >>> clearance = verifier.verify_and_clear(b"What are the payment terms?")
    >>> # clearance.commitment can be stored in audit log
    >>> # No known pattern matched. This does not prove the payload has no PII.

    On PII detection:
    >>> verifier.verify_and_clear(b"SSN: 123-45-6789")
    # Raises PrivacyViolationError
    """

    def __init__(
        self,
        session_id: str = "",
        strict_mode: bool = True,
    ) -> None:
        """
        Parameters
        ----------
        session_id  : Pipeline session identifier for audit correlation
        strict_mode : If True (default), blocks on any pattern match.
                      If False, logs warning but allows through (NOT recommended).
        """
        self._session_id = session_id or hashlib.sha256(
            str(time.time()).encode()
        ).hexdigest()[:16]
        self._strict = strict_mode
        self._scheme = CommitmentScheme()
        self._audit_log: List[dict] = []

        logger.info(
            f"PIIVerifier: Initialised "
            f"(session={self._session_id}, strict={strict_mode})"
        )

    def _detect_pii(self, payload: bytes) -> List[str]:
        """
        Scan payload for PII patterns.

        Returns list of pattern names that matched (empty = clean).
        """
        text = payload.decode("utf-8", errors="replace")
        violations: List[str] = []

        for pattern, name in _VERIFICATION_PATTERNS:
            if pattern.search(text):
                violations.append(name)

        return violations

    def verify_and_clear(
        self,
        payload: bytes,
        label: str = "",
    ) -> VerifiedClearance:
        """
        Scan a payload for PII patterns and commit to it if none match.

        Parameters
        ----------
        payload : The bytes payload to be verified (e.g. obfuscated query)
        label   : Optional human-readable label for audit correlation

        Returns
        -------
        VerifiedClearance token (store in audit log)

        Raises
        ------
        PrivacyViolationError : If PII patterns are detected and strict_mode=True
        """
        payload_hash = hashlib.sha256(payload).hexdigest()[:24]
        effective_label = label or f"verify_{payload_hash[:8]}"

        # Step 1: Detect PII
        violations = self._detect_pii(payload)

        if violations:
            audit_entry = {
                "event": "PII_VERIFICATION_FAILED",
                "payload_hash": payload_hash,
                "violations": violations,
                "timestamp": time.time(),
                "session_id": self._session_id,
            }
            self._audit_log.append(audit_entry)
            logger.error(
                f"PIIVerifier: BLOCKED — detected {violations} in payload "
                f"{payload_hash[:12]}..."
            )

            if self._strict:
                raise PrivacyViolationError(
                    violations=violations,
                    payload_hash=payload_hash,
                )
            else:
                logger.warning(
                    "PIIVerifier: Non-strict mode — PII violation logged but not blocked"
                )

        # Step 2: Commit to the clean payload
        commitment = self._scheme.commit(
            value=payload,
            label=effective_label,
        )

        # Step 3: Build clearance
        clearance = VerifiedClearance(
            payload_hash=payload_hash,
            commitment=commitment,
            timestamp=time.time(),
            session_id=self._session_id,
            patterns_checked=len(_VERIFICATION_PATTERNS),
        )

        # Step 4: Log clearance
        audit_entry = clearance.to_audit_record()
        self._audit_log.append(audit_entry)

        logger.info(
            f"PIIVerifier: CLEARED payload {payload_hash[:12]}... "
            f"({len(_VERIFICATION_PATTERNS)} patterns checked)"
        )

        return clearance

    def get_audit_log(self) -> List[dict]:
        """Return the full in-memory audit log for this session."""
        return list(self._audit_log)

    def export_audit_log(self, path: Optional[str] = None) -> str:
        """
        Export audit log as JSON string (optionally write to file).

        The audit log holds hashes, commitments and pattern names, not the payload.
        """
        log_json = json.dumps(self._audit_log, indent=2, default=str)
        if path:
            with open(path, "w") as f:
                f.write(log_json)
            logger.info(f"PIIVerifier: Audit log exported to {path}")
        return log_json
