"""
src/obfuscation/masking_engine.py
===================================
Tier-adaptive text obfuscation engine.

Obfuscation Strategies by Tier
-------------------------------
  TIER 1 (PUBLIC)       → Pass-through (no transformation)
  TIER 2 (INTERNAL)     → Email pseudonymisation, IPv4 redaction
  TIER 3 (CONFIDENTIAL) → SSN, IBAN, card, phone, amount and titled-name masking
  TIER 4 (RESTRICTED)   → Also dates, capitalised word pairs, 5+ digit numbers

Masking is pattern-based and misses things: lower-case names, single first
names, and any PII in text classified as PUBLIC.

Design: Deterministic pseudonymisation
--------------------------------------
Rather than random replacement, we use HMAC-SHA256(secret_key, original_value)
truncated to a readable token. This means:
  - Same input → same pseudonym within a session (referential integrity)
  - Not reversible, but a session key holder can confirm a guessed value
  - Cross-session pseudonyms differ (prevents correlation across sessions)
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .sensitivity_classifier import SensitivityClassifier, SensitivityTier

logger = logging.getLogger(__name__)


# ── Masking Patterns ─────────────────────────────────────────────────────────

# Compiled once at import for performance
_PATTERNS = {
    "email":       re.compile(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", re.I),
    "phone":       re.compile(r"\b\+?[\d\s\-().]{10,15}\b"),
    "ssn":         re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]?){15,16}\b"),
    "iban":        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b"),
    "ipv4":        re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
    "date":        re.compile(
        r"\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{2}[/-]\d{2})\b"
    ),
    "amount":      re.compile(r"\b(?:USD|AED|EUR|GBP|INR|SAR|QAR|KWD)\s*\d[\d,]*\.?\d*\b", re.I),
    "name_title":  re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+[A-Z][a-z]+\b"),
    "proper_noun": re.compile(r"\b[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}\b"),  # "John Smith"
}


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class MaskingResult:
    """
    Result of a masking operation.

    Attributes
    ----------
    masked_text     : The text after masking (may still contain PII the patterns miss)
    original_hash   : SHA-256 of original text (for audit, not reversible)
    tier            : Sensitivity tier applied
    replacements    : Count of substitutions made per pattern type
    session_key_id  : Identifies which session key was used for pseudonymisation
    """
    masked_text: str
    original_hash: str
    tier: SensitivityTier
    replacements: Dict[str, int] = field(default_factory=dict)
    session_key_id: str = ""

    @property
    def total_replacements(self) -> int:
        return sum(self.replacements.values())

    def to_dict(self) -> dict:
        return {
            "tier": self.tier.label,
            "original_hash": self.original_hash,
            "total_replacements": self.total_replacements,
            "replacements_by_type": self.replacements,
            "session_key_id": self.session_key_id,
        }


# ── Engine ────────────────────────────────────────────────────────────────────

class MaskingEngine:
    """
    Tier-adaptive text obfuscation with deterministic pseudonymisation.

    Usage
    -----
    >>> engine = MaskingEngine()
    >>> result = engine.mask(
    ...     "Send invoice to john.doe@acme.com for AED 5000",
    ...     tier=SensitivityTier.CONFIDENTIAL
    ... )
    >>> print(result.masked_text)
    'Send invoice to [EMAIL-a3f9] for [AMOUNT-REDACTED]'
    """

    def __init__(
        self,
        session_key: Optional[bytes] = None,
        classifier: Optional[SensitivityClassifier] = None,
    ) -> None:
        """
        Parameters
        ----------
        session_key : 32-byte key for HMAC pseudonymisation.
                      If None, a random key is generated for this session.
        classifier  : SensitivityClassifier instance (created if not provided)
        """
        self._session_key = session_key or secrets.token_bytes(32)
        self._session_key_id = hashlib.sha256(self._session_key).hexdigest()[:12]
        self._classifier = classifier or SensitivityClassifier()

        logger.info(
            f"MaskingEngine: Initialised "
            f"(session_key_id={self._session_key_id})"
        )

    # ── HMAC Pseudonymisation ────────────────────────────────────────────────

    def _pseudonymise(self, value: str, prefix: str) -> str:
        """
        Generate a stable, session-specific pseudonym for a value.
        HMAC-SHA256(session_key, value) → first 4 hex bytes → '[PREFIX-abcd1234]'
        """
        h = hmac.new(
            self._session_key,
            value.encode("utf-8", errors="replace"),
            hashlib.sha256
        ).hexdigest()[:8]
        return f"[{prefix}-{h}]"

    # ── Tier-Specific Masking Strategies ─────────────────────────────────────

    def _mask_tier1_public(self, text: str) -> Tuple[str, Dict[str, int]]:
        """No transformation — pass through."""
        return text, {}

    def _mask_tier2_internal(self, text: str) -> Tuple[str, Dict[str, int]]:
        """
        Light masking: pseudonymise emails and IP addresses only.
        Preserves document structure and readability.
        """
        counts: Dict[str, int] = {}
        result = text

        # Emails → deterministic pseudonym
        matches = _PATTERNS["email"].findall(result)
        for m in matches:
            result = result.replace(m, self._pseudonymise(m, "EMAIL"), 1)
        if matches:
            counts["email"] = len(matches)

        # IP addresses → generic placeholder
        ip_count = 0
        for m in _PATTERNS["ipv4"].findall(result):
            result = result.replace(m, "[IP-REDACTED]", 1)
            ip_count += 1
        if ip_count:
            counts["ipv4"] = ip_count

        return result, counts

    def _mask_tier3_confidential(self, text: str) -> Tuple[str, Dict[str, int]]:
        """
        Moderate masking: redact financial data, phone numbers, dates, named entities.
        """
        counts: Dict[str, int] = {}
        result = text

        # Start with INTERNAL-tier masking
        result, counts = self._mask_tier2_internal(result)

        # SSNs → hard redaction (too high risk for pseudonymisation)
        ssn_matches = _PATTERNS["ssn"].findall(result)
        for m in ssn_matches:
            result = result.replace(m, "[SSN-REDACTED]", 1)
        if ssn_matches:
            counts["ssn"] = len(ssn_matches)

        # IBAN → pseudonym
        iban_matches = _PATTERNS["iban"].findall(result)
        for m in iban_matches:
            result = result.replace(m, self._pseudonymise(m, "IBAN"), 1)
        if iban_matches:
            counts["iban"] = len(iban_matches)

        # Credit card numbers → hard redaction
        cc_matches = _PATTERNS["credit_card"].findall(result)
        for m in cc_matches:
            result = result.replace(m, "[CC-REDACTED]", 1)
        if cc_matches:
            counts["credit_card"] = len(cc_matches)

        # Phone numbers → pseudonym
        phone_matches = _PATTERNS["phone"].findall(result)
        for m in phone_matches:
            stripped = m.strip()
            if len(stripped) >= 7:  # Filter false positives
                result = result.replace(m, self._pseudonymise(stripped, "PHONE"), 1)
                counts["phone"] = counts.get("phone", 0) + 1

        # Monetary amounts → placeholder
        amount_matches = _PATTERNS["amount"].findall(result)
        for m in amount_matches:
            result = result.replace(m, "[AMOUNT-REDACTED]", 1)
        if amount_matches:
            counts["amount"] = len(amount_matches)

        # Named titles (Mr. John Smith) → pseudonym
        name_matches = _PATTERNS["name_title"].findall(result)
        for m in name_matches:
            result = result.replace(m, self._pseudonymise(m, "PERSON"), 1)
        if name_matches:
            counts["named_entity"] = len(name_matches)

        return result, counts

    def _mask_tier4_restricted(self, text: str) -> Tuple[str, Dict[str, int]]:
        """
        Strongest masking: date redaction first (to prevent phone regex eating
        date strings), then all CONFIDENTIAL-tier transformations, then proper
        noun suppression and residual number hashing.
        """
        counts: Dict[str, int] = {}
        result = text

        # Step 1: Dates FIRST — before phone regex in tier3 eats them
        date_matches = _PATTERNS["date"].findall(result)
        for m in date_matches:
            result = result.replace(m, "[DATE-REDACTED]", 1)
        if date_matches:
            counts["date"] = len(date_matches)

        # Step 2: Apply CONFIDENTIAL-tier (which calls INTERNAL-tier)
        result, conf_counts = self._mask_tier3_confidential(result)
        counts.update(conf_counts)

        # Step 3: Proper nouns (FirstName LastName patterns) → pseudonym
        proper_matches = _PATTERNS["proper_noun"].findall(result)
        for m in proper_matches:
            result = result.replace(m, self._pseudonymise(m, "ENTITY"), 1)
        if proper_matches:
            counts["proper_noun"] = counts.get("named_entity", 0) + len(proper_matches)

        # Step 4: Any remaining standalone numbers (5+ digits) → pseudonym
        digit_pattern = re.compile(r"\b\d{5,}\b")
        for m in digit_pattern.findall(result):
            result = result.replace(m, self._pseudonymise(m, "NUM"), 1)
            counts["number"] = counts.get("number", 0) + 1

        return result, counts

    # ── Public API ───────────────────────────────────────────────────────────

    def mask(
        self,
        text: str,
        tier: Optional[SensitivityTier] = None,
    ) -> MaskingResult:
        """
        Apply tier-appropriate obfuscation to text.

        Parameters
        ----------
        text : Input text to obfuscate
        tier : Sensitivity tier override. If None, auto-classified.

        Returns
        -------
        MaskingResult with masked text and metadata
        """
        import hashlib

        # Auto-classify if no tier provided
        if tier is None:
            classification = self._classifier.classify(text)
            tier = classification.tier
            logger.debug(
                f"MaskingEngine: Auto-classified to {tier.label} "
                f"(score={classification.score})"
            )

        original_hash = hashlib.sha256(text.encode()).hexdigest()[:16]

        # Dispatch to tier-appropriate masking
        strategy = {
            SensitivityTier.PUBLIC:       self._mask_tier1_public,
            SensitivityTier.INTERNAL:     self._mask_tier2_internal,
            SensitivityTier.CONFIDENTIAL: self._mask_tier3_confidential,
            SensitivityTier.RESTRICTED:   self._mask_tier4_restricted,
        }[tier]

        masked_text, replacements = strategy(text)

        result = MaskingResult(
            masked_text=masked_text,
            original_hash=original_hash,
            tier=tier,
            replacements=replacements,
            session_key_id=self._session_key_id,
        )

        if result.total_replacements > 0:
            logger.info(
                f"MaskingEngine: Masked {result.total_replacements} patterns "
                f"(tier={tier.label}, hash={original_hash})"
            )

        return result

    def mask_batch(
        self,
        texts: List[str],
        auto_classify: bool = True,
    ) -> List[MaskingResult]:
        """
        Mask a batch of texts with auto-classification.

        Parameters
        ----------
        texts         : List of text strings
        auto_classify : If True, classify each text independently.
                        If False, uses the highest tier across all texts.
        """
        if auto_classify:
            return [self.mask(text) for text in texts]
        else:
            # Conservative: apply highest tier to all
            tier = self._classifier.get_highest_tier(texts)
            logger.info(
                f"MaskingEngine: Batch masking {len(texts)} texts "
                f"at uniform tier={tier.label}"
            )
            return [self.mask(text, tier=tier) for text in texts]
