"""One place that turns `retrieval.backend` into a searcher with the common signature search(conn, query, principal, k).

Backends: bm25 (CPU, default) | postgres_fts | dense (bge-large + pgvector HNSW) | hybrid (BM25 + dense, weighted sum or RRF).
Dense and hybrid refuse to start unless EVERY unit of the snapshot has a vector: with partial coverage the dense side would
silently ignore most of the corpus and the results would be wrong without any error."""
from __future__ import annotations

from pathlib import Path

from ..db.load import connect
from .lexical import Bm25Searcher, search as pg_fts


def dense_coverage(root: Path, size: int, seed: int) -> tuple[int, int]:
    from .dense import snapshot_ids
    ids = snapshot_ids(root, size, seed)
    with connect() as conn:
        have = conn.execute("SELECT count(*) FROM units WHERE emb IS NOT NULL AND doc_id = ANY(%s)", (ids,)).fetchone()[0]
    return have, len(ids)


def make_searcher(cfg: dict, root: Path, size: int, seed: int = 42):
    r = cfg.get("retrieval", {})
    backend = r.get("backend", "bm25")
    if backend == "postgres_fts":
        return pg_fts
    bm25 = Bm25Searcher(root / f"data/build/{size}_seed{seed}/bm25")
    if backend == "bm25":
        return bm25
    if backend not in ("dense", "hybrid"):
        raise ValueError(f"unknown retrieval.backend {backend!r} (bm25 | postgres_fts | dense | hybrid)")
    have, total = dense_coverage(root, size, seed)
    if have < total:
        raise RuntimeError(f"retrieval.backend={backend} needs vectors for the whole {size}-unit snapshot, but only {have}/{total} are embedded. "
                           f"Run `secureagent embed --size {size}` then `secureagent dense-index`, or use backend: bm25.")
    from .dense import DenseSearcher, Embedder, HybridSearcher
    h = cfg.get("hybrid", {})
    dense = DenseSearcher(Embedder(), ef_search=h.get("ef_search", 100))
    if backend == "dense":
        return dense
    return HybridSearcher(bm25, dense, h.get("method", "wsum"), h.get("alpha", 0.5), h.get("rrf_k", 60), h.get("depth", 50))
