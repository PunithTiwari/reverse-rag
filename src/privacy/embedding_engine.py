"""
src/privacy/embedding_engine.py
================================
Local embedding generation using sentence-transformers.

All embedding computation happens on the local machine.
No text is sent to an external API during embedding. The model itself is
downloaded from Hugging Face on first use.
The DP noise layer is applied immediately after generation —
the clean embedding never persists to disk.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import List, Optional, Union

import numpy as np

from .dp_embeddings import DifferentialPrivacyEngine, DPMechanism

logger = logging.getLogger(__name__)

# ── Model Registry ───────────────────────────────────────────────────────────

# Recommended models: balanced privacy-utility tradeoffs
RECOMMENDED_MODELS = {
    "fast":    "all-MiniLM-L6-v2",     # 384-dim, ~80MB, best for dev/test
    "balanced":"all-mpnet-base-v2",    # 768-dim, ~420MB, recommended for prod
    "legal":   "legal-bert-base-uncased",  # Domain-specific legal text
    "medical": "BiomedBERT-base-uncased",  # Domain-specific medical text
}

DEFAULT_MODEL = RECOMMENDED_MODELS["fast"]


# ── Engine ────────────────────────────────────────────────────────────────────

class EmbeddingEngine:
    """
    Local embedding generation with noise added to each embedding.

    The privacy pipeline:
      text → [local model] → clean embedding → [DP noise] → noisy embedding → store

    The clean embedding is ephemeral (never persisted).

    Usage
    -----
    >>> engine = EmbeddingEngine(epsilon=0.5)
    >>> emb = engine.embed("Patient has history of hypertension")
    >>> print(emb.shape, emb.dtype)
    (384,) float32
    """

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL,
        epsilon: float = 1.0,
        delta: float = 1e-5,
        mechanism: DPMechanism = DPMechanism.GAUSSIAN,
        device: str = "cpu",
        cache_dir: Optional[Path] = None,
    ) -> None:
        """
        Parameters
        ----------
        model_name : HuggingFace model name (local or downloaded)
        epsilon    : DP privacy budget
        delta      : DP failure probability
        mechanism  : Noise mechanism (Laplace or Gaussian)
        device     : "cpu", "cuda", or "mps"
        cache_dir  : Optional local cache for model weights
        """
        self.model_name = model_name
        self.device = device
        self._model = None  # Lazy load
        self._dp_engine = DifferentialPrivacyEngine(
            epsilon=epsilon,
            delta=delta,
            mechanism=mechanism,
        )
        self._cache_dir = cache_dir
        self._embedding_dim: Optional[int] = None

        logger.info(
            f"EmbeddingEngine: model={model_name}, ε={epsilon}, "
            f"δ={delta:.0e}, mechanism={mechanism.value}, device={device}"
        )

    def _load_model(self) -> None:
        """Lazy-load the sentence-transformer model."""
        if self._model is not None:
            return

        try:
            from sentence_transformers import SentenceTransformer
        except ImportError:
            raise ImportError(
                "sentence-transformers not installed. "
                "Run: pip install sentence-transformers"
            )

        kwargs: dict = {"device": self.device}
        if self._cache_dir:
            kwargs["cache_folder"] = str(self._cache_dir)

        logger.info(f"EmbeddingEngine: Loading model '{self.model_name}'...")
        self._model = SentenceTransformer(self.model_name, **kwargs)
        test_emb = self._model.encode(["test"], show_progress_bar=False)
        self._embedding_dim = test_emb.shape[1]
        logger.info(
            f"EmbeddingEngine: Model loaded, "
            f"embedding_dim={self._embedding_dim}"
        )

    # ── Public API ───────────────────────────────────────────────────────────

    def embed(
        self,
        text: str,
        apply_dp: bool = True,
    ) -> np.ndarray:
        """
        Generate a DP-noisy embedding for a single text.

        Parameters
        ----------
        text     : Input text to embed
        apply_dp : Whether to apply DP noise (default True; set False only for testing)

        Returns
        -------
        numpy array of shape (embedding_dim,)
        """
        self._load_model()

        # Generate clean embedding locally
        clean_emb = self._model.encode(
            [text],
            normalize_embeddings=True,  # L2 normalise → bounded sensitivity
            show_progress_bar=False,
            convert_to_numpy=True,
        )[0]  # shape: (dim,)

        if not apply_dp:
            logger.warning("EmbeddingEngine: DP disabled — raw embedding returned")
            return clean_emb.astype(np.float32)

        # Apply DP noise — clean_emb is not returned or stored
        noisy_emb = self._dp_engine.privatise(clean_emb)

        # Content-free audit fingerprint (hash of clean embedding — no text)
        fingerprint = hashlib.sha256(clean_emb.tobytes()).hexdigest()[:16]
        logger.debug(
            f"EmbeddingEngine: Embedded text "
            f"(clean_fingerprint={fingerprint}, "
            f"noisy_norm={np.linalg.norm(noisy_emb):.4f})"
        )

        return noisy_emb

    def embed_batch(
        self,
        texts: List[str],
        apply_dp: bool = True,
        batch_size: int = 32,
    ) -> np.ndarray:
        """
        Embed a list of texts with DP noise.

        Parameters
        ----------
        texts      : List of text strings
        apply_dp   : Whether to apply DP noise
        batch_size : Encoding batch size (memory/speed tradeoff)

        Returns
        -------
        numpy array of shape (len(texts), embedding_dim)
        """
        self._load_model()

        all_embeddings = []
        for i in range(0, len(texts), batch_size):
            batch = texts[i:i + batch_size]
            clean_batch = self._model.encode(
                batch,
                normalize_embeddings=True,
                show_progress_bar=False,
                convert_to_numpy=True,
                batch_size=batch_size,
            )

            if apply_dp:
                noisy_batch = self._dp_engine.privatise_batch(clean_batch)
                all_embeddings.append(noisy_batch)
            else:
                all_embeddings.append(clean_batch.astype(np.float32))

        result = np.vstack(all_embeddings)
        logger.info(
            f"EmbeddingEngine: Batch embedded {len(texts)} texts → "
            f"shape {result.shape}"
        )
        return result

    def embed_for_query(
        self,
        query: str,
    ) -> np.ndarray:
        """
        Embed a search query for retrieval.

        Query embeddings use half the noise of document embeddings
        because the query itself is typically user-generated (lower sensitivity)
        and utility matters more for retrieval quality.

        Internally uses epsilon * 2 for queries (larger epsilon = less noise).
        This noise is not counted against the document engine's budget.
        """
        self._load_model()

        # Create a query-specific DP engine with relaxed privacy
        from .dp_embeddings import DifferentialPrivacyEngine
        query_dp = DifferentialPrivacyEngine(
            epsilon=self._dp_engine.epsilon * 2,
            delta=self._dp_engine.delta,
            mechanism=self._dp_engine.mechanism,
        )

        clean_emb = self._model.encode(
            [query],
            normalize_embeddings=True,
            show_progress_bar=False,
            convert_to_numpy=True,
        )[0]

        return query_dp.privatise(clean_emb)

    # ── Utility ──────────────────────────────────────────────────────────────

    @property
    def embedding_dim(self) -> int:
        """Return the embedding dimension (loads model if needed)."""
        if self._embedding_dim is None:
            self._load_model()
        return self._embedding_dim  # type: ignore

    def privacy_report(self) -> dict:
        """Return privacy configuration for audit logging."""
        return {
            "model": self.model_name,
            "device": self.device,
            "dp": self._dp_engine.report(),
        }
