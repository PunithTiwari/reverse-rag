# Differential Privacy — Mathematical Foundations

## Definition (Dwork et al., 2006)

A randomised mechanism M: D → R satisfies (ε, δ)-differential privacy if for all adjacent datasets D, D' (differing in exactly one record), and all measurable subsets S ⊆ R:

```
P[M(D) ∈ S] ≤ e^ε · P[M(D') ∈ S] + δ
```

When δ = 0, this is **pure ε-DP** (Laplace mechanism).
When δ > 0, this is **(ε, δ)-DP** (Gaussian mechanism).

## Sensitivity

For f: D → R^d, the **L2 sensitivity** is:
```
Δf = max_{adjacent D, D'} ||f(D) - f(D')||₂
```

For unit-normalised embeddings:  `Δf ≤ 2` (triangle inequality on the unit sphere).
With L2 clipping to radius c:    `Δf ≤ c` (we use c = 1.0).

## Gaussian Mechanism

Add noise N(0, σ²·I_d) where:
```
σ = Δf · √(2 ln(1.25/δ)) / ε
```

This satisfies (ε, δ)-DP for the chosen parameters.

## Privacy Budget Guide

| Domain | Recommended ε | δ | σ (d=384) | Utility Impact |
|---|---|---|---|---|
| Medical records | 0.1 | 1e-6 | ~86.5 | High noise |
| Legal documents | 0.3 | 1e-5 | ~28.8 | Moderate noise |
| Financial data | 0.5 | 1e-5 | ~17.3 | Acceptable |
| Internal comms | 1.0 | 1e-5 | ~8.6 | Low noise |
| Public content | 3.0 | 1e-4 | ~2.9 | Minimal noise |

## Composition

Under **basic composition**, k mechanisms each satisfying (ε_i, δ_i)-DP:
```
Combined: (Σ ε_i, Σ δ_i)-DP
```

Under **advanced composition** (Kairouz et al., 2015), with k queries each (ε, δ)-DP:
```
Combined: (ε√(2k ln(1/δ')), kδ + δ')-DP
```

For tight composition across many queries, use Rényi DP (RDP) accountant via Opacus.

## Reference

Dwork, C., & Roth, A. (2014). *The Algorithmic Foundations of Differential Privacy.*  
Foundations and Trends in Theoretical Computer Science, 9(3–4), 211–407.  
https://www.cis.upenn.edu/~aaroth/Papers/privacybook.pdf
