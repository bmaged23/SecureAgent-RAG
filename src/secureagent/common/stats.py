"""Confidence intervals and fraction parsing used by every evaluation report."""
from __future__ import annotations

import math


def wilson(k: int, n: int, z: float = 1.96, digits: int | None = None) -> tuple[float, float]:
    """Wilson score interval (default 95%) for k events in n trials. `digits` rounds the bounds for stored reports; None keeps full precision."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    lo, hi = max(0.0, c - h), min(1.0, c + h)
    return (lo, hi) if digits is None else (round(lo, digits), round(hi, digits))


def upper_bound_zero(n: int, z: float = 1.96) -> float:
    """95% upper confidence bound on a rate when 0 events were observed in n trials (Wilson)."""
    return wilson(0, n, z)[1]


def parse_fraction(text: str) -> tuple[int, int]:
    """'7/18' -> (7, 18)."""
    a, b = text.split("/")
    return int(a), int(b)
