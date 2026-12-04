"""Deterministic random generators keyed by a seed and a path of labels, so every generated case or record is reproducible on its own."""
from __future__ import annotations

import random


def seeded_rng(seed: int, *parts) -> random.Random:
    return random.Random(":".join(map(str, (seed, *parts))))
