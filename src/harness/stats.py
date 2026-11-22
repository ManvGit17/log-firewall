"""Small statistics helpers."""

from __future__ import annotations

import math


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """Wilson score interval for a proportion k/n (95% by default). Returns (low, high) in [0, 1]."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def fmt_rate(k: int, n: int) -> str:
    if n == 0:
        return "n/a (0 runs)"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {100 * k / n:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"


def fisher_exact(k1: int, n1: int, k2: int, n2: int) -> float:
    """Two-sided Fisher exact test p-value for k1/n1 vs k2/n2 (sum of tables no more likely than the observed)."""
    total_k, n = k1 + k2, n1 + n2

    def p(x: int) -> float:
        return math.comb(n1, x) * math.comb(n2, total_k - x) / math.comb(n, total_k)

    lo, hi = max(0, total_k - n2), min(n1, total_k)
    observed = p(k1)
    return min(1.0, sum(q for x in range(lo, hi + 1) if (q := p(x)) <= observed * (1 + 1e-9)))
