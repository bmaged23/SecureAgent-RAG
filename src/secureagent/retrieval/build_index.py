from __future__ import annotations

import time
from pathlib import Path

import yaml

from . import bm25


def main_build(size: int, seed: int, root: Path) -> int:
    p = yaml.safe_load(open(root / "configs/default.yaml"))["bm25"]
    d = root / f"data/build/{size}_seed{seed}"
    t = time.time()
    ix = bm25.build(d / "units.jsonl", p["k1"], p["b"], p["title_weight"])
    bm25.save(ix, d / "bm25")
    print(f"bm25 index {ix.params} built in {time.time() - t:.1f}s")
    return 0
