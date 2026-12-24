# Differential Privacy: Mathematical Foundations

> This page covers the theory the noise layer is based on. **The code does not give a formal differential privacy guarantee yet.** See [Gaps Between Theory and Code](#gaps-between-theory-and-code).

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
With L2 clipping to radius c:    `Δf ≤ 2c` by the same argument. The code clips to c = 1.0.

## Gaussian Mechanism

Add noise N(0, σ²·I_d) where:
```
σ = Δf · √(2 ln(1.25/δ)) / ε
```

This satisfies (ε, δ)-DP for ε < 1, when Δf is a true bound on the sensitivity.

## Gaps Between Theory and Code

- **Sensitivity is too low.** The code uses Δf = 1. Two clipped embeddings can be up to 2 apart, so the noise should be twice as large for the stated ε.
- **ε above 1 is accepted.** The formula above is only proven for ε < 1.
- **Laplace noise is scaled by the wrong norm.** It needs the L1 sensitivity, and the code uses the L2 clip bound.
- **Query noise isn't counted.** With a real embedding model, each query uses a new noise engine, so its cost is not added to the budget.

## Noise Levels in Practice

These are the σ values the code uses per coordinate. An embedding of length 1 with 384 dimensions has coordinates of about 0.05, so the noise is far larger than the signal in every row.

| ε | δ | σ |
|---|---|---|
| 0.1 | 1e-6 | 53.0 |
| 0.3 | 1e-5 | 16.1 |
| 0.5 | 1e-5 | 9.7 |
| 1.0 | 1e-5 | 4.8 |
| 3.0 | 1e-4 | 1.4 |

In a test on synthetic vectors, search at ε from 0.1 to 5 did no better than picking at random. The [README](../README.md#-noise-and-search-quality) has the results and the script.

## Composition

Under **basic composition**, k mechanisms each satisfying (ε_i, δ_i)-DP:
```
Combined: (Σ ε_i, Σ δ_i)-DP
```

Under **advanced composition** (Kairouz et al., 2015), with k queries each (ε, δ)-DP:
```
Combined: (ε√(2k ln(1/δ')), kδ + δ')-DP
```

The code keeps a simple running total (basic composition) and stops after 100 uses of an engine. A Rényi DP (RDP) accountant through Opacus is planned.

## Reference

Dwork, C., & Roth, A. (2014). *The Algorithmic Foundations of Differential Privacy.*  
Foundations and Trends in Theoretical Computer Science, 9(3–4), 211–407.  
https://www.cis.upenn.edu/~aaroth/Papers/privacybook.pdf
