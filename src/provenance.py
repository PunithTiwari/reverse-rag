"""
src/provenance.py
==================
Semantic Provenance Tracker — hash-chained event log, designed to record the
transformations a document chunk undergoes.

Status: built as a module, with no tests yet. The pipeline does not call it yet.

Why Provenance?
---------------
In regulated environments (GDPR Art. 5, UAE PDPL, HIPAA §164.312),
organisations must demonstrate *how* data was processed and *what*
transformations were applied. Provenance is meant to help with that
without storing the original sensitive content.

Every event is:
  1. Assigned a monotonic sequence number
  2. Linked to the previous event via a hash-chain (tamper-evident)
  3. Stored with a content hash, NOT the content itself
  4. Kept in an in-memory log that can be exported as JSON-L

Hash Chain
----------
  event_0.chain_hash = SHA3-256(event_0_payload)
  event_1.chain_hash = SHA3-256(event_0.chain_hash || event_1_payload)
  event_N.chain_hash = SHA3-256(event_{N-1}.chain_hash || event_N_payload)

Changing, inserting or removing an event in the middle breaks the chain.
The chain does not cover the metadata field, and it cannot show that events
were removed from the end unless the head hash is kept somewhere else.
Verification is O(N) with a single sequential pass.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Event Types ───────────────────────────────────────────────────────────────

class ProvenanceEventType(str, Enum):
    SESSION_START       = "SESSION_START"
    DOCUMENT_INGESTED   = "DOCUMENT_INGESTED"
    CHUNK_CREATED       = "CHUNK_CREATED"
    TIER_CLASSIFIED     = "TIER_CLASSIFIED"
    TEXT_MASKED         = "TEXT_MASKED"
    EMBEDDING_GENERATED = "EMBEDDING_GENERATED"
    DP_NOISE_APPLIED    = "DP_NOISE_APPLIED"
    ENCRYPTED           = "ENCRYPTED"
    ZKP_VERIFIED        = "ZKP_VERIFIED"
    QUERY_RECEIVED      = "QUERY_RECEIVED"
    CONTEXT_ASSEMBLED   = "CONTEXT_ASSEMBLED"
    LLM_DISPATCHED      = "LLM_DISPATCHED"
    RESPONSE_RETURNED   = "RESPONSE_RETURNED"
    SESSION_ENDED       = "SESSION_ENDED"
    PRIVACY_VIOLATION   = "PRIVACY_VIOLATION"


# ── Data Models ───────────────────────────────────────────────────────────────

@dataclass
class ProvenanceEvent:
    """
    A single immutable provenance record.

    Attributes
    ----------
    event_type      : Type of transformation or pipeline event
    sequence        : Monotonic counter within this session
    session_id      : Pipeline session this event belongs to
    timestamp       : Unix timestamp
    content_hash    : SHA-256 of the transformed content (NOT the content)
    metadata        : Structured key-value context (safe to log)
    chain_hash      : SHA3-256 chained with previous event (tamper-evident)
    chunk_id        : Optional chunk identifier for traceability
    """
    event_type:   str
    sequence:     int
    session_id:   str
    timestamp:    float
    content_hash: str
    metadata:     Dict = field(default_factory=dict)
    chain_hash:   str  = ""
    chunk_id:     str  = ""

    def to_dict(self) -> dict:
        return {
            "event_type":   self.event_type,
            "sequence":     self.sequence,
            "session_id":   self.session_id,
            "timestamp":    self.timestamp,
            "content_hash": self.content_hash,
            "chunk_id":     self.chunk_id,
            "metadata":     self.metadata,
            "chain_hash":   self.chain_hash,
        }

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))

    def _payload_bytes(self) -> bytes:
        """Canonical bytes representation for chaining (no chain_hash field)."""
        payload = {
            "event_type":   self.event_type,
            "sequence":     self.sequence,
            "session_id":   self.session_id,
            "timestamp":    self.timestamp,
            "content_hash": self.content_hash,
            "chunk_id":     self.chunk_id,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


# ── Tracker ───────────────────────────────────────────────────────────────────

class ProvenanceTracker:
    """
    Hash-chained provenance log for pipeline events.

    Usage
    -----
    >>> tracker = ProvenanceTracker(session_id="abc123")
    >>> tracker.record(
    ...     ProvenanceEventType.TIER_CLASSIFIED,
    ...     content=b"masked chunk text",
    ...     metadata={"tier": "RESTRICTED", "score": 12},
    ...     chunk_id="chunk_001",
    ... )
    >>> tracker.verify_chain()
    True
    """

    def __init__(self, session_id: str, audit_dir: Optional[Path] = None) -> None:
        self._session_id = session_id
        self._events: List[ProvenanceEvent] = []
        self._sequence = 0
        self._last_chain_hash = "0" * 64  # Genesis hash
        self._audit_dir = audit_dir

        # Record session start immediately
        self.record(
            ProvenanceEventType.SESSION_START,
            content=session_id.encode(),
            metadata={"session_id": session_id},
        )
        logger.info(f"ProvenanceTracker: Session {session_id} started")

    def record(
        self,
        event_type: ProvenanceEventType,
        content: bytes,
        metadata: Optional[Dict] = None,
        chunk_id: str = "",
    ) -> ProvenanceEvent:
        """
        Record a provenance event.

        Parameters
        ----------
        event_type : The type of transformation
        content    : The transformed content (hashed, NOT stored)
        metadata   : Structured context safe for audit logs
        chunk_id   : Optional chunk identifier

        Returns
        -------
        The created ProvenanceEvent
        """
        content_hash = hashlib.sha256(content).hexdigest()

        event = ProvenanceEvent(
            event_type=event_type.value,
            sequence=self._sequence,
            session_id=self._session_id,
            timestamp=time.time(),
            content_hash=content_hash,
            metadata=metadata or {},
            chunk_id=chunk_id,
        )

        # Compute chain hash: SHA3-256(prev_chain_hash || event_payload)
        chain_input = self._last_chain_hash.encode() + event._payload_bytes()
        event.chain_hash = hashlib.sha3_256(chain_input).hexdigest()

        self._events.append(event)
        self._last_chain_hash = event.chain_hash
        self._sequence += 1

        logger.debug(
            f"Provenance[{self._sequence-1}]: {event_type.value} "
            f"chunk={chunk_id or 'n/a'} hash={content_hash[:12]}..."
        )
        return event

    def verify_chain(self) -> bool:
        """
        Verify the integrity of the entire hash chain.
        Returns True if the chain is intact, False if a link does not match.
        Metadata changes and events removed from the end are not detected.
        """
        if not self._events:
            return True

        prev_chain_hash = "0" * 64  # Genesis

        for i, event in enumerate(self._events):
            expected_chain = hashlib.sha3_256(
                prev_chain_hash.encode() + event._payload_bytes()
            ).hexdigest()

            if event.chain_hash != expected_chain:
                logger.error(
                    f"ProvenanceTracker: CHAIN BROKEN at sequence {i}! "
                    f"Expected chain_hash={expected_chain[:16]}..., "
                    f"Got={event.chain_hash[:16]}..."
                )
                return False

            prev_chain_hash = event.chain_hash

        logger.info(
            f"ProvenanceTracker: Chain verified OK "
            f"({len(self._events)} events, session={self._session_id})"
        )
        return True

    def get_summary(self) -> Dict:
        """Return a summary of all events for reporting."""
        event_counts: Dict[str, int] = {}
        for e in self._events:
            event_counts[e.event_type] = event_counts.get(e.event_type, 0) + 1

        return {
            "session_id":   self._session_id,
            "total_events": len(self._events),
            "event_counts": event_counts,
            "chain_intact": self.verify_chain(),
            "first_event":  self._events[0].timestamp if self._events else None,
            "last_event":   self._events[-1].timestamp if self._events else None,
            "head_hash":    self._last_chain_hash[:24] + "...",
        }

    def export_jsonl(self, path: Optional[Path] = None) -> str:
        """
        Export all events as JSON Lines (one JSON object per line).
        Each line is an independent, parseable record.
        Content is stored as hashes only. Metadata is written as given, so
        callers must keep PII out of it.
        """
        lines = [e.to_json_line() for e in self._events]
        jsonl = "\n".join(lines)

        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(jsonl, encoding="utf-8")
            logger.info(
                f"ProvenanceTracker: Exported {len(lines)} events to {path}"
            )

        return jsonl

    def export_json(self, path: Optional[Path] = None) -> str:
        """Export all events as a pretty-printed JSON array."""
        data = {
            "summary": self.get_summary(),
            "events": [e.to_dict() for e in self._events],
        }
        out = json.dumps(data, indent=2, default=str)
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(out, encoding="utf-8")
        return out

    @property
    def event_count(self) -> int:
        return len(self._events)

    @property
    def head_hash(self) -> str:
        return self._last_chain_hash
