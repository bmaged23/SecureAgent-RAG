"""Deterministic selection of public HotpotQA passages with qrels and reference answers."""
from __future__ import annotations

import hashlib
import heapq
import random
from pathlib import Path



def _parquet():
    """pyarrow is only needed to read the raw corpus, so it is an optional extra (keeps the API image small)."""
    try:
        import pyarrow.parquet as pq
    except ImportError as e:
        raise SystemExit("reading the raw corpus needs pyarrow: pip install 'secureagent-rag[ingest]'") from e
    return pq


def priority(seed: int, doc_id: str) -> int:
    """Seeded, stable ordering key. Smaller N is always a prefix of larger N (nested indexes)."""
    return int.from_bytes(hashlib.blake2b(f"{seed}:{doc_id}".encode(), digest_size=8).digest(), "big")


def content_hash(title: str, text: str) -> str:
    return hashlib.sha256(f"{title}\n{text}".encode()).hexdigest()


def select_queries(raw: Path, seed: int, n_queries: int) -> dict:
    """Pick fixed evaluation queries; join qrels, query text and reference answers."""
    pq = _parquet()
    qrels = pq.read_table(raw / "beir/qrels_test.parquet").to_pylist()
    positives: dict[str, list[str]] = {}
    for r in qrels:
        if r["score"] > 0:
            positives.setdefault(r["query-id"], []).append(str(r["corpus-id"]))
    qtext = {r["_id"]: r["text"] for r in pq.read_table(raw / "beir/queries.parquet").to_pylist()
             if r["_id"] in positives}
    answers = {r["id"]: r["answer"] for r in
               pq.read_table(raw / "hotpot/fullwiki_validation.parquet", columns=["id", "answer"]).to_pylist()}
    ids = sorted(q for q in positives if q in qtext)
    random.Random(seed).shuffle(ids)
    chosen = sorted(ids[:n_queries])
    out = {}
    for q in chosen:
        out[q] = {"query": qtext[q], "positives": sorted(positives[q]), "answer": answers.get(q)}
    return out


def select_passages(raw: Path, seed: int, target: int, positive_ids: set[str]) -> list[dict]:
    pq = _parquet()
    """Stream the 5.2M-passage corpus; keep all positives, then lowest-priority distractors.

    Over-selects 3% so that exact-duplicate removal still reaches `target`.
    """
    want = int(target * 1.03) + len(positive_ids)
    heap: list[tuple[int, str, str, str]] = []  # max-heap via negated priority
    found_pos: dict[str, dict] = {}
    pf = pq.ParquetFile(raw / "beir/corpus.parquet")
    for batch in pf.iter_batches(batch_size=50_000, columns=["_id", "title", "text"]):
        for did, title, text in zip(batch["_id"].to_pylist(), batch["title"].to_pylist(), batch["text"].to_pylist()):
            if did in positive_ids:
                found_pos[did] = {"id": did, "title": title, "text": text}
                continue
            item = (-priority(seed, did), did, title, text)
            if len(heap) < want:
                heapq.heappush(heap, item)
            elif item > heap[0]:
                heapq.heapreplace(heap, item)
    rest = sorted(heap, key=lambda x: -x[0])  # ascending priority
    rest_docs = [{"id": d, "title": t, "text": x} for _, d, t, x in rest]
    return list(found_pos.values()) + rest_docs, found_pos
