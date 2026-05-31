"""
src/obfuscation/sensitivity_classifier.py
==========================================
Rule-based sensitivity tier classification with configurable PII pattern scoring.

Sensitivity Tiers
-----------------
  TIER 1 - PUBLIC       : No known PII. Minimal obfuscation.
  TIER 2 - INTERNAL     : Low-risk identifiers (email, usernames). Light masking.
  TIER 3 - CONFIDENTIAL : Financial data, personal identifiers. Moderate masking.
  TIER 4 - RESTRICTED   : Medical records, legal docs, biometrics. Maximum obfuscation.

Classification Method
---------------------
Each text chunk is scored against a weighted pattern dictionary.
The score maps to a tier threshold. This approach is:
  - Deterministic (same input always produces same tier)
  - Auditable (score components are logged)
  - Extensible (add patterns without code changes via config)
  - Fast (no ML model required for classification)

For production: augment with a fine-tuned NER classifier as a second pass.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ── Tier Definitions ─────────────────────────────────────────────────────────

class SensitivityTier(IntEnum):
    PUBLIC       = 1
    INTERNAL     = 2
    CONFIDENTIAL = 3
    RESTRICTED   = 4

    @property
    def label(self) -> str:
        return self.name

    @property
    def description(self) -> str:
        return {
            1: "No known PII — minimal obfuscation",
            2: "Low-risk identifiers — light masking",
            3: "Financial/personal data — moderate masking",
            4: "Regulated data (medical/legal) — maximum obfuscation",
        }[self.value]


# ── Pattern Registry ─────────────────────────────────────────────────────────

# Keyword patterns with integer weights.
# Higher weight = higher contribution to RESTRICTED/CONFIDENTIAL classification.
# Tuned empirically against test cases — see tests/test_classifier.py.

KEYWORD_PATTERNS: Dict[str, int] = {
    # Identity / Legal (weight 4+)
    "ssn":          4,
    "passport":     3,
    "national id":  3,
    "driver":       2,
    "license":      2,

    # Medical (weight 3-4)
    "diagnos":      3,
    "medical":      3,
    "patient":      3,
    "prescription": 3,
    "medication":   3,
    "treatment":    2,
    "clinical":     2,
    "symptom":      2,
    "hospital":     1,

    # Financial (weight 2-4)
    "iban":         3,
    "credit card":  4,
    "account":      1,
    "invoice":      1,
    "payment":      1,
    "salary":       2,
    "bank":         1,
    "swift":        2,
    "transaction":  1,
    "tax id":       3,
    "vat":          1,

    # Personal (weight 2-3)
    "dob":          2,
    "date of birth":3,
    "address":      2,
    "phone":        2,
    "biometric":    4,
    "fingerprint":  4,
    "retina":       4,

    # Legal (weight 2-3)
    "confidential": 2,
    "privileged":   3,
    "attorney":     2,
    "contract":     1,
    "nda":          2,
    "settlement":   2,
}

# Regex patterns with weights (applied after keyword scoring)
REGEX_PATTERNS: List[Tuple[str, int]] = [
    # Email address
    (r"[\w.+-]+@[\w-]+\.[a-z]{2,}", 2),
    # SSN format: XXX-XX-XXXX — weight 7 so SSN alone always hits RESTRICTED
    # Must come BEFORE phone pattern to prevent double-counting
    (r"\b\d{3}-\d{2}-\d{4}\b", 7),
    # Phone numbers (various formats) — only fires if SSN regex did not
    (r"\b\+?[\d\s\-().]{10,15}\b", 1),
    # IPv4 addresses
    (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", 1),
    # Credit card: 16 digits
    (r"\b(?:\d[ -]?){15,16}\b", 4),
    # IBAN: 2 letters + up to 34 digits
    (r"\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b", 3),
]

# Tier score thresholds
TIER_THRESHOLDS = {
    SensitivityTier.RESTRICTED:   7,
    SensitivityTier.CONFIDENTIAL: 4,
    SensitivityTier.INTERNAL:     2,
    SensitivityTier.PUBLIC:       0,
}


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class ClassificationResult:
    """
    Detailed result of a sensitivity classification.

    Attributes
    ----------
    tier        : Assigned sensitivity tier
    score       : Numeric score that drove the tier decision
    matched     : List of (pattern, weight) tuples that contributed to score
    text_hash   : SHA-256 of input text for audit correlation (not the text itself)
    char_count  : Text length for context
    """
    tier: SensitivityTier
    score: int
    matched: List[Tuple[str, int]] = field(default_factory=list)
    text_hash: str = ""
    char_count: int = 0

    def to_dict(self) -> dict:
        return {
            "tier": self.tier.label,
            "tier_value": int(self.tier),
            "score": self.score,
            "matched_patterns": [{"pattern": p, "weight": w} for p, w in self.matched],
            "text_hash": self.text_hash,
            "char_count": self.char_count,
            "description": self.tier.description,
        }


# ── Classifier ────────────────────────────────────────────────────────────────

class SensitivityClassifier:
    """
    Pattern-based sensitivity tier classifier.

    Usage
    -----
    >>> clf = SensitivityClassifier()
    >>> result = clf.classify("Patient SSN: 123-45-6789, diagnosed with hypertension")
    >>> print(result.tier)
    SensitivityTier.RESTRICTED
    """

    def __init__(
        self,
        keyword_patterns: Optional[Dict[str, int]] = None,
        regex_patterns: Optional[List[Tuple[str, int]]] = None,
        thresholds: Optional[Dict[SensitivityTier, int]] = None,
    ) -> None:
        self._keywords = keyword_patterns or KEYWORD_PATTERNS
        self._regex = regex_patterns or REGEX_PATTERNS
        self._thresholds = thresholds or TIER_THRESHOLDS

        # Pre-compile regexes for performance
        self._compiled_regex = [
            (re.compile(pattern, re.IGNORECASE), weight)
            for pattern, weight in self._regex
        ]

        logger.info(
            f"SensitivityClassifier: {len(self._keywords)} keyword patterns, "
            f"{len(self._regex)} regex patterns"
        )

    def classify(self, text: str) -> ClassificationResult:
        """
        Classify a text chunk into a sensitivity tier.

        Parameters
        ----------
        text : Input text to classify

        Returns
        -------
        ClassificationResult with tier, score, and matched patterns
        """
        import hashlib
        text_lower = text.lower()
        score = 0
        matched: List[Tuple[str, int]] = []

        # ── Keyword scoring ──────────────────────────────────────────────────
        for pattern, weight in self._keywords.items():
            if pattern in text_lower:
                score += weight
                matched.append((pattern, weight))

        # ── Regex scoring ────────────────────────────────────────────────────
        email_regex_matched = False
        ssn_regex_matched = False
        for compiled_regex, weight in self._compiled_regex:
            # Skip phone regex if SSN regex already matched (SSN looks like a phone)
            is_phone_pattern = compiled_regex.pattern == r"\b\+?[\d\s\-().]{10,15}\b"
            if is_phone_pattern and ssn_regex_matched:
                continue

            if compiled_regex.search(text):
                score += weight
                matched.append((compiled_regex.pattern[:30], weight))
                # Track which high-priority regexes fired
                if r"@" in compiled_regex.pattern:
                    email_regex_matched = True
                if r"\d{3}-\d{2}-\d{4}" in compiled_regex.pattern:
                    ssn_regex_matched = True

        # ── Email @ character scoring (only if email regex did NOT already fire) ──
        if not email_regex_matched:
            email_count = text.count("@")
            if email_count > 0:
                score += email_count * 2
                matched.append(("@-symbol", email_count * 2))

        # ── Tier assignment ──────────────────────────────────────────────────
        tier = SensitivityTier.PUBLIC
        for candidate_tier in [
            SensitivityTier.RESTRICTED,
            SensitivityTier.CONFIDENTIAL,
            SensitivityTier.INTERNAL,
        ]:
            if score >= self._thresholds[candidate_tier]:
                tier = candidate_tier
                break

        text_hash = hashlib.sha256(text.encode()).hexdigest()[:16]

        result = ClassificationResult(
            tier=tier,
            score=score,
            matched=matched,
            text_hash=text_hash,
            char_count=len(text),
        )

        logger.debug(
            f"SensitivityClassifier: tier={tier.label}, score={score}, "
            f"text_hash={text_hash}, matched={len(matched)} patterns"
        )

        return result

    def classify_batch(self, texts: List[str]) -> List[ClassificationResult]:
        """Classify a list of texts and return results in order."""
        return [self.classify(text) for text in texts]

    def get_highest_tier(self, texts: List[str]) -> SensitivityTier:
        """Return the highest (most sensitive) tier across a list of texts."""
        results = self.classify_batch(texts)
        return max(r.tier for r in results)
