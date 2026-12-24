"""
src/pipeline.py
================
Reverse-RAG: Main orchestration pipeline.

Pipeline Flow
-------------
  Document                          External API
  ─────────                         ────────────
  Ingest → Classify → Mask → Embed → Pattern Check → Query LLM → Return

The LLM receives masked text. Embeddings stay local. The audit log records the
result of each pre-send check.

Session Lifecycle
-----------------
1. Initialise: root key, derived keys, session context
2. Ingest: Load and chunk documents
3. Index: Generate noisy embeddings → in-memory list
4. Query: Transform query, retrieve, assemble the prompt, scan it for PII patterns
5. Generate: Call LLM with masked context
6. Teardown: Drop the root key, export audit log

Usage (CLI)
-----------
  python -m src.pipeline --document contracts/nda.pdf --query "What are the exclusions?"

Usage (Python)
--------------
  from src.pipeline import ReverseRAGPipeline
  pipe = ReverseRAGPipeline(epsilon=0.5)
  pipe.ingest_text("Confidential: Patient John Smith, DOB 1980-03-15...")
  response = pipe.query("What are the main findings?")
  print(response.answer)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import numpy as np

# ── Module imports (graceful degradation when optional deps missing) ──────────

from .crypto.tpm_interface import TPMInterface
from .crypto.aes_gcm import AESGCMEngine
from .privacy.dp_embeddings import DifferentialPrivacyEngine, DPMechanism
from .obfuscation.sensitivity_classifier import SensitivityClassifier, SensitivityTier
from .obfuscation.masking_engine import MaskingEngine
from .zkp.commitment_scheme import CommitmentScheme
from .zkp.pii_verifier import PIIVerifier, PrivacyViolationError

logger = logging.getLogger(__name__)

# ── Optional heavy dependencies ───────────────────────────────────────────────

def _try_import_embedding_engine():
    try:
        from .privacy.embedding_engine import EmbeddingEngine
        return EmbeddingEngine
    except ImportError:
        logger.warning("sentence-transformers not installed — embeddings disabled")
        return None


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class DocumentChunk:
    """A processed document chunk ready for indexing."""
    text: str
    masked_text: str
    tier: SensitivityTier
    embedding: Optional[np.ndarray]
    chunk_id: str
    source: str = ""
    replacements: int = 0


@dataclass
class QueryResponse:
    """Response from the privacy-preserving query pipeline."""
    answer: str
    query_masked: str
    chunks_retrieved: int
    tier: SensitivityTier
    session_id: str
    audit_entries: int
    latency_ms: float
    privacy_report: dict = field(default_factory=dict)


# ── Pipeline ─────────────────────────────────────────────────────────────────

class ReverseRAGPipeline:
    """
    Privacy-first RAG pipeline with edge execution.

    Classification, masking and embedding are local. The external API receives
    masked text that has passed a pattern check, so prompt privacy depends on
    the masking. Embeddings are never sent.

    shamir_k and shamir_n are accepted but not used yet. The AES-GCM engine is
    created but nothing is encrypted with it yet.

    Usage
    -----
    >>> pipeline = ReverseRAGPipeline(epsilon=0.5)
    >>> pipeline.ingest_text("Confidential document content...")
    >>> response = pipeline.query("What are the key terms?")
    """

    def __init__(
        self,
        epsilon: float = 1.0,
        delta: float = 1e-5,
        mechanism: str = "gaussian",
        shamir_k: int = 3,
        shamir_n: int = 5,
        model_name: str = "all-MiniLM-L6-v2",
        strict_pii: bool = True,
        use_tpm: Optional[bool] = None,
        llm_provider: str = "none",  # "openai", "ollama", "none" (dry-run)
        llm_model: str = "gpt-4o-mini",
        audit_dir: Optional[Path] = None,
    ) -> None:
        self._session_id = hashlib.sha256(
            str(time.time_ns()).encode()
        ).hexdigest()[:16]

        self._audit_dir = audit_dir or Path("data/audit")
        self._audit_dir.mkdir(parents=True, exist_ok=True)

        logger.info(
            f"ReverseRAGPipeline: Initialising session={self._session_id}, "
            f"ε={epsilon}, δ={delta:.0e}, provider={llm_provider}"
        )

        # ── Layer 1: Root key and key derivation ──────────────────────────────
        self._tpm = TPMInterface(use_hardware=use_tpm)
        self._tpm.initialise()

        # ── Layer 2: Encryption (engine created, not used yet) ────────────────
        key_mat = self._tpm.derive_key("embedding_encryption")
        self._crypto = AESGCMEngine(key_mat)

        # ── Layer 4: Embedding noise ──────────────────────────────────────────
        mech = DPMechanism(mechanism.lower())
        self._dp = DifferentialPrivacyEngine(
            epsilon=epsilon,
            delta=delta,
            mechanism=mech,
        )

        # ── Layer 5: Classification + Masking ─────────────────────────────────
        self._classifier = SensitivityClassifier()
        masking_key_mat = self._tpm.derive_key("masking_pseudonym")
        self._masker = MaskingEngine(session_key=masking_key_mat.key)

        # ── Layer 6: Pre-send pattern check ───────────────────────────────────
        self._verifier = PIIVerifier(
            session_id=self._session_id,
            strict_mode=strict_pii,
        )

        # ── Embedding Engine (lazy) ───────────────────────────────────────────
        self._model_name = model_name
        self._embedding_engine = None  # Loaded on first use

        # ── In-memory vector store ────────────────────────────────────────────
        self._chunks: List[DocumentChunk] = []

        # ── LLM config ───────────────────────────────────────────────────────
        self._llm_provider = llm_provider
        self._llm_model = llm_model

        logger.info(
            f"ReverseRAGPipeline: Initialised "
            f"({'HW TPM' if self._tpm._hardware else 'SW fallback'})"
        )

    def _get_embedding_engine(self):
        """Lazy-load the embedding engine. Returns None if unavailable."""
        if self._embedding_engine is None:
            EmbeddingEngine = _try_import_embedding_engine()
            if EmbeddingEngine is None:
                return None
            try:
                self._embedding_engine = EmbeddingEngine(
                    model_name=self._model_name,
                    epsilon=self._dp.epsilon,
                    delta=self._dp.delta,
                )
                # Trigger model load here to catch ImportError early
                _ = self._embedding_engine.embedding_dim
            except (ImportError, OSError) as exc:
                logger.warning(
                    f"EmbeddingEngine unavailable ({exc}) — "
                    "using random-vector fallback. Install sentence-transformers for real embeddings."
                )
                self._embedding_engine = None
                return None
        return self._embedding_engine

    # ── Document Ingestion ───────────────────────────────────────────────────

    def ingest_text(
        self,
        text: str,
        source: str = "inline",
        chunk_size: int = 500,
        chunk_overlap: int = 50,
    ) -> int:
        """
        Ingest a text document into the local privacy-preserving index.

        The raw text is not stored. Only the masked text and a noisy embedding
        are kept, in memory. Anything the masking misses stays in the masked text.

        Parameters
        ----------
        text        : Raw document text
        source      : Document source identifier
        chunk_size  : Characters per chunk
        chunk_overlap: Overlap between adjacent chunks

        Returns
        -------
        Number of chunks indexed
        """
        chunks_added = 0

        # Simple character-based chunking with overlap
        positions = range(0, len(text), chunk_size - chunk_overlap)
        raw_chunks = [text[i:i + chunk_size] for i in positions if i < len(text)]

        logger.info(
            f"Pipeline: Ingesting {len(text)} chars from {source!r} "
            f"→ {len(raw_chunks)} chunks"
        )

        for idx, raw_chunk in enumerate(raw_chunks):
            if not raw_chunk.strip():
                continue

            chunk_id = hashlib.sha256(
                f"{self._session_id}:{source}:{idx}:{raw_chunk[:32]}".encode()
            ).hexdigest()[:16]

            # Step 1: Classify sensitivity
            classification = self._classifier.classify(raw_chunk)

            # Step 2: Mask
            masking_result = self._masker.mask(raw_chunk, tier=classification.tier)

            # Step 3: Generate DP embedding from masked text
            emb_engine = self._get_embedding_engine()
            if emb_engine is not None:
                embedding = emb_engine.embed(masking_result.masked_text, apply_dp=True)
            else:
                # Fallback: random unit vector (for testing without sentence-transformers)
                embedding = np.random.randn(384).astype(np.float32)
                embedding /= np.linalg.norm(embedding)
                embedding = self._dp.privatise(embedding)

            # Step 4: Store chunk (masked text only, never raw)
            doc_chunk = DocumentChunk(
                text="[REDACTED — raw text not stored]",
                masked_text=masking_result.masked_text,
                tier=classification.tier,
                embedding=embedding,
                chunk_id=chunk_id,
                source=source,
                replacements=masking_result.total_replacements,
            )
            self._chunks.append(doc_chunk)
            chunks_added += 1

            logger.debug(
                f"Pipeline: Indexed chunk {chunk_id[:8]} "
                f"[{classification.tier.label}] "
                f"({masking_result.total_replacements} redactions)"
            )

        logger.info(
            f"Pipeline: Indexed {chunks_added} chunks from {source!r}"
        )
        return chunks_added

    def ingest_file(self, path: str) -> int:
        """
        Ingest a document file. Supports .txt, .md, .rst, .pdf, .docx.
        """
        p = Path(path)
        supported = {".txt", ".md", ".rst", ".pdf", ".docx"}

        # Check extension FIRST — gives a clear error on unsupported types
        if p.suffix.lower() not in supported:
            raise ValueError(
                f"Unsupported file type: {p.suffix!r}. "
                f"Supported: {sorted(supported)}"
            )

        if not p.exists():
            raise FileNotFoundError(f"Document not found: {path}")

        if p.suffix.lower() in (".txt", ".md", ".rst"):
            text = p.read_text(encoding="utf-8", errors="replace")
            return self.ingest_text(text, source=p.name)

        elif p.suffix.lower() == ".pdf":
            try:
                import pypdf
                reader = pypdf.PdfReader(str(p))
                text = "\n\n".join(
                    page.extract_text() or "" for page in reader.pages
                )
                return self.ingest_text(text, source=p.name)
            except ImportError:
                raise ImportError("pypdf not installed. Run: pip install pypdf")

        elif p.suffix.lower() == ".docx":
            try:
                from docx import Document
                doc = Document(str(p))
                text = "\n\n".join(para.text for para in doc.paragraphs)
                return self.ingest_text(text, source=p.name)
            except ImportError:
                raise ImportError("python-docx not installed. Run: pip install python-docx")

        # Should never reach here given the check above
        raise ValueError(f"Unsupported file type: {p.suffix}")

    # ── Query ────────────────────────────────────────────────────────────────

    def query(
        self,
        user_query: str,
        top_k: int = 3,
    ) -> QueryResponse:
        """
        Run a RAG query with masking and a pre-send check.

        Steps:
        1. Classify and mask the query
        2. Generate a noisy query embedding
        3. Retrieve top-k similar chunks (cosine similarity)
        4. Assemble context from masked chunks
        5. Scan the outgoing prompt for PII patterns
        6. Call LLM (if configured)

        Parameters
        ----------
        user_query : Natural language question
        top_k      : Number of relevant chunks to retrieve

        Returns
        -------
        QueryResponse with answer and privacy metadata
        """
        start_time = time.time()

        if not self._chunks:
            logger.warning("Pipeline: No documents indexed — query on empty index")

        # Step 1: Classify + mask query
        query_tier = self._classifier.classify(user_query).tier
        masked_query = self._masker.mask(user_query, tier=query_tier)

        # Step 2: Query embedding (noisy)
        emb_engine = self._get_embedding_engine()
        if emb_engine is not None:
            query_emb = emb_engine.embed_for_query(masked_query.masked_text)
        else:
            query_emb = np.random.randn(384).astype(np.float32)
            query_emb /= np.linalg.norm(query_emb)
            query_emb = self._dp.privatise(query_emb)

        # Step 3: Retrieve by cosine similarity
        retrieved = self._retrieve(query_emb, top_k=top_k)

        # Step 4: Assemble masked context
        context_parts = [c.masked_text for c in retrieved]
        context = "\n\n---\n\n".join(context_parts)

        # Step 5: Assemble prompt from masked text
        prompt = self._build_prompt(masked_query.masked_text, context)
        prompt_bytes = prompt.encode("utf-8")

        # Step 6: Pre-send pattern check
        try:
            clearance = self._verifier.verify_and_clear(
                prompt_bytes,
                label=f"query_{self._session_id[:8]}",
            )
        except PrivacyViolationError as e:
            logger.error(f"Pipeline: Query blocked by PII verifier: {e}")
            return QueryResponse(
                answer=f"[BLOCKED] Residual PII detected in prompt. {e}",
                query_masked=masked_query.masked_text,
                chunks_retrieved=len(retrieved),
                tier=query_tier,
                session_id=self._session_id,
                audit_entries=len(self._verifier.get_audit_log()),
                latency_ms=(time.time() - start_time) * 1000,
            )

        # Step 7: Call LLM
        answer = self._call_llm(prompt)

        latency_ms = (time.time() - start_time) * 1000
        logger.info(
            f"Pipeline: Query completed in {latency_ms:.1f}ms, "
            f"retrieved {len(retrieved)} chunks"
        )

        return QueryResponse(
            answer=answer,
            query_masked=masked_query.masked_text,
            chunks_retrieved=len(retrieved),
            tier=query_tier,
            session_id=self._session_id,
            audit_entries=len(self._verifier.get_audit_log()),
            latency_ms=latency_ms,
            privacy_report=self._dp.report(),
        )

    def _retrieve(
        self,
        query_emb: np.ndarray,
        top_k: int,
    ) -> List[DocumentChunk]:
        """Retrieve top-k chunks by cosine similarity."""
        if not self._chunks:
            return []

        similarities = []
        for chunk in self._chunks:
            if chunk.embedding is None:
                continue
            # Cosine similarity
            q_norm = query_emb / (np.linalg.norm(query_emb) + 1e-8)
            c_norm = chunk.embedding / (np.linalg.norm(chunk.embedding) + 1e-8)
            sim = float(np.dot(q_norm, c_norm))
            similarities.append((sim, chunk))

        similarities.sort(key=lambda x: x[0], reverse=True)
        return [chunk for _, chunk in similarities[:top_k]]

    def _build_prompt(self, masked_query: str, context: str) -> str:
        """Build the prompt from masked text for LLM dispatch."""
        if not context.strip():
            return (
                f"Answer the following question as helpfully as possible.\n\n"
                f"Question: {masked_query}"
            )
        return (
            f"Use the following context to answer the question. "
            f"If the answer cannot be found in the context, say so.\n\n"
            f"Context:\n{context}\n\n"
            f"Question: {masked_query}\n\nAnswer:"
        )

    def _call_llm(self, prompt: str) -> str:
        """Dispatch to configured LLM provider."""
        if self._llm_provider == "none":
            logger.info("Pipeline: LLM provider=none — returning prompt preview")
            return f"[DRY RUN] Prompt ({len(prompt)} chars): {prompt[:200]}..."

        elif self._llm_provider == "openai":
            try:
                from openai import OpenAI
                client = OpenAI()
                resp = client.chat.completions.create(
                    model=self._llm_model,
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=1024,
                )
                return resp.choices[0].message.content or ""
            except Exception as e:
                return f"[LLM ERROR] {e}"

        elif self._llm_provider == "ollama":
            try:
                import requests
                resp = requests.post(
                    "http://localhost:11434/api/generate",
                    json={"model": self._llm_model, "prompt": prompt, "stream": False},
                    timeout=60,
                )
                return resp.json().get("response", "[No response]")
            except Exception as e:
                return f"[OLLAMA ERROR] {e}"

        return f"[Unknown provider: {self._llm_provider}]"

    # ── Teardown + Audit ─────────────────────────────────────────────────────

    def teardown(self) -> None:
        """End the session: drop the root key and index, and export the audit log."""
        audit_path = self._audit_dir / f"audit_{self._session_id}.json"
        self._verifier.export_audit_log(str(audit_path))
        self._tpm.wipe()
        self._chunks.clear()
        logger.info(
            f"Pipeline: Session {self._session_id} torn down. "
            f"Audit log: {audit_path}"
        )

    def get_session_report(self) -> dict:
        """Return a summary report of the current session."""
        return {
            "session_id": self._session_id,
            "chunks_indexed": len(self._chunks),
            "tpm_attestation": self._tpm.get_attestation_report(),
            "dp_report": self._dp.report(),
            "audit_entries": len(self._verifier.get_audit_log()),
        }


# ── CLI Entry Point ───────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Reverse-RAG: mask text locally, then query an LLM (research prototype)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--document", help="Path to document file to ingest")
    parser.add_argument("--text", help="Inline text to ingest")
    parser.add_argument("--query", required=True, help="Query to run")
    parser.add_argument("--epsilon", type=float, default=1.0, help="Noise setting (lower = more noise)")
    parser.add_argument("--top-k", type=int, default=3, help="Chunks to retrieve")
    parser.add_argument(
        "--provider", default="none",
        choices=["none", "openai", "ollama"],
        help="LLM provider"
    )
    parser.add_argument("--model", default="gpt-4o-mini", help="LLM model name")
    parser.add_argument("--threshold", type=int, default=3,
                        help="Shamir threshold k (accepted, not used yet)")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )

    pipeline = ReverseRAGPipeline(
        epsilon=args.epsilon,
        llm_provider=args.provider,
        llm_model=args.model,
        shamir_k=args.threshold,
    )

    try:
        # Ingest
        if args.document:
            n = pipeline.ingest_file(args.document)
            print(f"\n✅ Indexed {n} chunks from {args.document}")
        if args.text:
            n = pipeline.ingest_text(args.text, source="cli")
            print(f"\n✅ Indexed {n} chunks from inline text")

        # Query
        print(f"\n🔍 Query: {args.query}")
        response = pipeline.query(args.query, top_k=args.top_k)

        print(f"\n{'─'*60}")
        print(f"🔐 Session:          {response.session_id}")
        print(f"🎭 Masked query:     {response.query_masked}")
        print(f"📊 Tier:             {response.tier.label}")
        print(f"📦 Chunks retrieved: {response.chunks_retrieved}")
        print(f"🔏 Audit entries:    {response.audit_entries}")
        print(f"⏱  Latency:          {response.latency_ms:.1f}ms")
        print(f"\n📝 Answer:\n{response.answer}")
        print(f"{'─'*60}")

        # Session report
        report = pipeline.get_session_report()
        print(f"\n📋 Session Report:")
        print(json.dumps(report, indent=2, default=str))

    finally:
        pipeline.teardown()


if __name__ == "__main__":
    main()
