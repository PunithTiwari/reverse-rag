"""
src/privacy/dp_embeddings.py
=============================
Differential privacy noise mechanisms for embedding vectors.

Status: the noise is calibrated from the formulas below, but it is not yet a
formal privacy guarantee. See Known Gaps.

Privacy Model
-------------
We adopt the (ε, δ)-differential privacy model from Dwork et al. (2006).

For a function f: D → R^d mapping a document to its embedding:
  - Sensitivity Δf = max ||f(d) - f(d')|| (L2 norm, adjacent documents)
  - Laplace mechanism: add Lap(0, Δf/ε) noise per coordinate
  - Gaussian mechanism: add N(0, (Δf·σ)²) noise, where σ = √(2ln(1.25/δ))/ε

Choice of Mechanism
-------------------
  Laplace  → pure ε-DP (no δ term) when scaled by L1 sensitivity
  Gaussian → (ε,δ)-DP when scaled by L2 sensitivity, for ε < 1

We default to Gaussian for embedding use because:
  1. Embeddings are unit-normalised (bounded sensitivity Δf ≤ 2)
  2. The Gaussian mechanism uses L2 sensitivity, which clipping bounds directly

Known Gaps
----------
  - Two vectors in the unit ball can be 2 apart, but the code uses Δf = clip_norm = 1
  - The Laplace noise uses the L2 clip bound, not the L1 sensitivity it needs
  - The Gaussian formula is only proven for ε < 1, and higher values are accepted
  - At ε from 0.1 to 5 the noise swamps a 384-dimension embedding, so search
    does no better than chance (measured on synthetic vectors, see README)

Reference
---------
Dwork, C. & Roth, A. (2014). The Algorithmic Foundations of Differential Privacy.
FnTCS 9(3-4), 211-407. https://www.cis.upenn.edu/~aaroth/Papers/privacybook.pdf
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from enum import Enum
from typing import Optional

import numpy as np

logger = logging.getLogger(__name__)


# ── Enumerations ─────────────────────────────────────────────────────────────

class DPMechanism(str, Enum):
    LAPLACE = "laplace"
    GAUSSIAN = "gaussian"


# ── Privacy Accounting ───────────────────────────────────────────────────────

@dataclass
class PrivacyBudget:
    """
    Tracks cumulative privacy expenditure across multiple queries.

    Attributes
    ----------
    epsilon_total   : Total privacy budget
    delta           : Failure probability (for Gaussian mechanism)
    epsilon_spent   : Accumulated epsilon across all noise applications
    queries         : Count of noisy queries made
    """
    epsilon_total: float
    delta: float = 1e-5
    epsilon_spent: float = 0.0
    queries: int = 0

    def spend(self, epsilon: float) -> None:
        self.epsilon_spent += epsilon
        self.queries += 1
        if self.epsilon_spent > self.epsilon_total:
            logger.warning(
                f"PrivacyBudget: BUDGET EXCEEDED! "
                f"Spent {self.epsilon_spent:.4f} of {self.epsilon_total:.4f} ε. "
                f"Privacy guarantees no longer hold for this session."
            )
        else:
            remaining = self.epsilon_total - self.epsilon_spent
            logger.debug(
                f"PrivacyBudget: Spent {epsilon:.4f} ε "
                f"(total: {self.epsilon_spent:.4f}/{self.epsilon_total:.4f}, "
                f"remaining: {remaining:.4f})"
            )

    @property
    def is_exhausted(self) -> bool:
        return self.epsilon_spent >= self.epsilon_total

    @property
    def remaining(self) -> float:
        return max(0.0, self.epsilon_total - self.epsilon_spent)


# ── DP Engine ────────────────────────────────────────────────────────────────

class DifferentialPrivacyEngine:
    """
    Adds noise to embedding vectors. See Known Gaps in the module docstring.

    Usage
    -----
    >>> dp = DifferentialPrivacyEngine(epsilon=0.5, delta=1e-5)
    >>> embedding = np.random.randn(384)
    >>> noisy_emb = dp.privatise(embedding, sensitivity=1.0)
    """

    def __init__(
        self,
        epsilon: float = 1.0,
        delta: float = 1e-5,
        mechanism: DPMechanism = DPMechanism.GAUSSIAN,
        clip_norm: float = 1.0,
        seed: Optional[int] = None,
    ) -> None:
        """
        Parameters
        ----------
        epsilon    : Privacy budget per query (lower = more private, less utility)
        delta      : Failure probability for Gaussian mechanism (use 1/N² where N=dataset size)
        mechanism  : Laplace (pure ε-DP) or Gaussian ((ε,δ)-DP)
        clip_norm  : L2 clip bound, also used as the sensitivity
        seed       : RNG seed for reproducibility (use None in production)
        """
        if epsilon <= 0:
            raise ValueError(f"Epsilon must be positive, got {epsilon}")
        if delta <= 0 or delta >= 1:
            raise ValueError(f"Delta must be in (0, 1), got {delta}")

        self.epsilon = epsilon
        self.delta = delta
        self.mechanism = mechanism
        self.clip_norm = clip_norm

        self._rng = np.random.default_rng(seed)
        self._budget = PrivacyBudget(epsilon_total=epsilon * 100, delta=delta)

        logger.info(
            f"DifferentialPrivacyEngine: ε={epsilon}, δ={delta:.0e}, "
            f"mechanism={mechanism.value}, clip_norm={clip_norm}"
        )

    # ── Sensitivity Control ──────────────────────────────────────────────────

    def _clip_embedding(self, embedding: np.ndarray) -> np.ndarray:
        """
        Clip embedding to L2 ball of radius clip_norm.

        The code then uses clip_norm as the sensitivity. Two clipped vectors
        can be up to 2 * clip_norm apart, so this still needs correcting.
        """
        norm = np.linalg.norm(embedding)
        if norm > self.clip_norm:
            return embedding * (self.clip_norm / norm)
        return embedding.copy()

    # ── Noise Mechanisms ─────────────────────────────────────────────────────

    def _laplace_noise(self, shape: tuple, sensitivity: float) -> np.ndarray:
        """
        Sample Laplace noise calibrated to (ε, sensitivity).
        Scale parameter b = sensitivity / epsilon.
        """
        scale = sensitivity / self.epsilon
        noise = self._rng.laplace(loc=0.0, scale=scale, size=shape)
        logger.debug(f"Laplace noise: scale={scale:.4f}, shape={shape}")
        return noise

    def _gaussian_noise(self, shape: tuple, sensitivity: float) -> np.ndarray:
        """
        Sample Gaussian noise calibrated to (ε, δ, sensitivity).

        Sigma formula from Dwork & Roth (2014), Appendix A:
          σ = sensitivity * √(2 ln(1.25/δ)) / ε

        This is the classic calibration for (ε,δ)-DP, proven for ε < 1.
        """
        sigma = sensitivity * math.sqrt(2 * math.log(1.25 / self.delta)) / self.epsilon
        noise = self._rng.normal(loc=0.0, scale=sigma, size=shape)
        logger.debug(f"Gaussian noise: σ={sigma:.4f}, shape={shape}")
        return noise

    # ── Public Interface ─────────────────────────────────────────────────────

    def privatise(
        self,
        embedding: np.ndarray,
        sensitivity: Optional[float] = None,
    ) -> np.ndarray:
        """
        Add noise to an embedding vector.

        Steps:
        1. Clip to L2 ball (bound sensitivity)
        2. Add calibrated noise
        3. Account for privacy budget expenditure

        Parameters
        ----------
        embedding   : Raw embedding vector (any float dtype)
        sensitivity : L2 sensitivity override (defaults to clip_norm)

        Returns
        -------
        Noisy embedding of the same shape as input
        """
        if self._budget.is_exhausted:
            raise RuntimeError(
                "Privacy budget exhausted. Create a new DifferentialPrivacyEngine "
                "with a fresh budget or increase epsilon_total."
            )

        emb = embedding.astype(np.float64)
        effective_sensitivity = sensitivity or self.clip_norm

        # Step 1: Clip
        clipped = self._clip_embedding(emb)

        # Step 2: Add noise
        if self.mechanism == DPMechanism.LAPLACE:
            noise = self._laplace_noise(clipped.shape, effective_sensitivity)
        else:  # GAUSSIAN
            noise = self._gaussian_noise(clipped.shape, effective_sensitivity)

        noisy = clipped + noise

        # Step 3: Budget accounting
        self._budget.spend(self.epsilon)

        return noisy.astype(np.float32)

    def privatise_batch(
        self,
        embeddings: np.ndarray,
        sensitivity: Optional[float] = None,
    ) -> np.ndarray:
        """
        Privatise a batch of embeddings efficiently.

        Parameters
        ----------
        embeddings : Array of shape (batch_size, embedding_dim)

        Returns
        -------
        Noisy embeddings of the same shape
        """
        if embeddings.ndim != 2:
            raise ValueError(
                f"Expected 2D batch array (N, D), got shape {embeddings.shape}"
            )

        noisy_batch = np.zeros_like(embeddings, dtype=np.float32)
        for i, emb in enumerate(embeddings):
            noisy_batch[i] = self.privatise(emb, sensitivity=sensitivity)

        logger.info(
            f"DifferentialPrivacyEngine: Privatised batch of "
            f"{len(embeddings)} embeddings"
        )
        return noisy_batch

    # ── Analysis Utilities ───────────────────────────────────────────────────

    def noise_magnitude(self, sensitivity: Optional[float] = None) -> float:
        """
        Return the expected L2 noise magnitude for a single privatisation.
        Useful for understanding the privacy-utility tradeoff.
        """
        s = sensitivity or self.clip_norm
        if self.mechanism == DPMechanism.LAPLACE:
            # E[||noise||₂] ≈ scale * sqrt(d) for d-dimensional Laplace
            # Return scale as a per-coordinate estimate
            return s / self.epsilon
        else:
            sigma = s * math.sqrt(2 * math.log(1.25 / self.delta)) / self.epsilon
            return sigma

    @property
    def privacy_budget(self) -> PrivacyBudget:
        """Access the current privacy budget state."""
        return self._budget

    def report(self) -> dict:
        """Return a summary dict for logging/audit."""
        return {
            "epsilon": self.epsilon,
            "delta": self.delta,
            "mechanism": self.mechanism.value,
            "clip_norm": self.clip_norm,
            "budget_spent": self._budget.epsilon_spent,
            "budget_remaining": self._budget.remaining,
            "queries_made": self._budget.queries,
            "expected_noise_magnitude": self.noise_magnitude(),
        }
