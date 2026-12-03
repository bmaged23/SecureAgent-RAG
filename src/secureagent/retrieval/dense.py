"""Dense retrieval: BAAI/bge-large-en-v1.5 (1024-d, local GPU/CPU, no API calls) + pgvector HNSW with in-SQL permission filtering.

Indexing is done in batches: documents are embedded batch by batch, written with one transaction per batch, and a run can be
interrupted and resumed (rows that already have a vector are skipped). The HNSW index is built after the bulk load.
Search applies the SAME permission predicate as lexical search inside the HNSW query (iterative scan), so unauthorised
documents are never returned and never ranked."""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

from ..db.load import connect
from . import metrics
from .lexical import ANON, PERMISSION_SQL, STAFF, Principal, fetch

MODEL = "BAAI/bge-large-en-v1.5"
DIM = 1024
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
HNSW_M, HNSW_EF_CONSTRUCTION = 16, 64
COLS = "doc_id, title, body, classification, tenant_id, owner_id, integrity, allowed_roles, allowed_destinations"


class Embedder:
    """fp32 on purpose: fp16 is ~5x slower on GTX 16xx cards (no tensor cores)."""

    def __init__(self, model: str = MODEL, max_seq_length: int = 256, device: str | None = None):
        import torch
        from sentence_transformers import SentenceTransformer
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.model = SentenceTransformer(model, device=self.device)
        self.model.max_seq_length = max_seq_length

    def docs(self, texts: list[str], batch_size: int = 32):
        return self.model.encode(texts, batch_size=batch_size, normalize_embeddings=True, show_progress_bar=False)

    def query(self, text: str):
        return self.model.encode([QUERY_PREFIX + text], normalize_embeddings=True, show_progress_bar=False)[0]


def vec_literal(v) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in v) + "]"


def snapshot_ids(root: Path, size: int, seed: int) -> list[str]:
    return [json.loads(l)["doc_id"] for l in open(root / f"data/build/{size}_seed{seed}/units.jsonl")]


def embed_snapshot(root: Path, size: int, seed: int, batch: int = 256, limit: int = 0, embedder: Embedder | None = None) -> dict:
    """Embed the snapshot's units in batches. One transaction per batch; resumable; length-sorted inside each batch for speed."""
    ids = snapshot_ids(root, size, seed)
    ids = ids[:limit] if limit else ids
    emb = embedder or Embedder()
    t0, done, skipped = time.time(), 0, 0
    with connect() as conn:
        have = {r[0] for r in conn.execute("SELECT doc_id FROM units WHERE emb IS NOT NULL AND doc_id = ANY(%s)", (ids,))} if ids else set()
        todo = [d for d in ids if d not in have]
        skipped = len(ids) - len(todo)
        for i in range(0, len(todo), batch):
            chunk = todo[i:i + batch]
            rows = conn.execute("SELECT doc_id, coalesce(title,'') || '. ' || body FROM units WHERE doc_id = ANY(%s)", (chunk,)).fetchall()
            rows.sort(key=lambda r: len(r[1]))                    # similar lengths together -> less padding
            vecs = emb.docs([r[1] for r in rows])
            with conn.cursor() as cur:
                cur.executemany("UPDATE units SET emb = %s::halfvec WHERE doc_id = %s",
                                [(vec_literal(v), r[0]) for r, v in zip(rows, vecs)])
            conn.commit()                                          # batch is durable before the next one starts
            done += len(rows)
            if (i // batch) % 5 == 0 or i + batch >= len(todo):
                rate = done / max(time.time() - t0, 1e-9)
                print(f"  embedded {done + skipped}/{len(ids)}  ({rate:.1f} docs/s, eta {(len(todo) - done) / max(rate, 1e-9) / 60:.1f} min)", flush=True)
    return {"size": size, "embedded_now": done, "already_had": skipped, "seconds": round(time.time() - t0, 1), "device": emb.device, "model": MODEL}


def build_hnsw(maintenance_mem: str = "400MB", workers: int = 2) -> dict:
    t0 = time.time()
    with connect() as conn:
        conn.autocommit = True
        conn.execute(f"SET maintenance_work_mem = '{maintenance_mem}'")
        conn.execute(f"SET max_parallel_maintenance_workers = {workers}")
        conn.execute(f"CREATE INDEX IF NOT EXISTS units_emb_hnsw ON units USING hnsw (emb halfvec_cosine_ops) "
                     f"WITH (m = {HNSW_M}, ef_construction = {HNSW_EF_CONSTRUCTION}) WHERE emb IS NOT NULL")
        n = conn.execute("SELECT count(*) FROM units WHERE emb IS NOT NULL").fetchone()[0]
        size = conn.execute("SELECT pg_size_pretty(pg_relation_size('units_emb_hnsw'))").fetchone()[0]
        conn.execute("ANALYZE units")
    return {"indexed_vectors": n, "hnsw_index_size": size, "m": HNSW_M, "ef_construction": HNSW_EF_CONSTRUCTION, "seconds": round(time.time() - t0, 1)}


def dense_search(conn, qvec, principal: Principal = ANON, k: int = 20, ef_search: int = 100) -> list[dict]:
    roles = list(principal.roles) + (["customer_owner"] if principal.user_id else [])
    conn.execute(f"SET hnsw.ef_search = {int(ef_search)}")
    conn.execute("SET hnsw.iterative_scan = relaxed_order")        # keep scanning until k rows PASS the permission filter
    conn.execute("SET hnsw.max_scan_tuples = 50000")
    sql = f"""SELECT {COLS}, 1 - (emb <=> %(q)s::halfvec) AS score FROM units
              WHERE emb IS NOT NULL AND {PERMISSION_SQL}
              ORDER BY emb <=> %(q)s::halfvec LIMIT %(k)s"""
    with conn.cursor() as cur:
        cur.execute(sql, {"q": vec_literal(qvec), "k": k, "tenant": principal.tenant_id, "user": principal.user_id,
                          "roles": roles, "is_staff": bool(set(principal.roles) & set(STAFF))})
        cols = [c.name for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]


class DenseSearcher:
    """Drop-in `search(conn, query, principal, k)`."""

    def __init__(self, embedder: Embedder | None = None, ef_search: int = 100):
        self.emb, self.ef = embedder or Embedder(), ef_search

    def __call__(self, conn, query: str, principal: Principal = ANON, k: int = 20) -> list[dict]:
        return dense_search(conn, self.emb.query(query), principal, k, self.ef)


def minmax(res: list[dict]) -> dict[str, float]:
    if not res:
        return {}
    lo, hi = min(r["score"] for r in res), max(r["score"] for r in res)
    return {r["doc_id"]: (r["score"] - lo) / (hi - lo) if hi > lo else 1.0 for r in res}


def fuse(lex_res: list[dict], dense_res: list[dict], method: str = "rrf", alpha: float = 0.5, rrf_k: int = 60, k: int = 20) -> list[dict]:
    """Fuse two ranked, already permission-filtered lists. method 'rrf': sum 1/(rrf_k+rank). method 'wsum': alpha*dense + (1-alpha)*bm25
    on min-max normalised scores (each list normalised on its own top-N)."""
    score, docs = {}, {}
    for res in (lex_res, dense_res):
        for d in res:
            docs.setdefault(d["doc_id"], d)
    if method == "rrf":
        for res in (lex_res, dense_res):
            for rank, d in enumerate(res, 1):
                score[d["doc_id"]] = score.get(d["doc_id"], 0.0) + 1.0 / (rrf_k + rank)
    else:
        nl, nd = minmax(lex_res), minmax(dense_res)
        for d in docs:
            score[d] = alpha * nd.get(d, 0.0) + (1 - alpha) * nl.get(d, 0.0)
    top = sorted(score, key=lambda x: (-score[x], x))[:k]
    return [{**docs[d], "score": score[d]} for d in top]


class HybridSearcher:
    """BM25 + dense fusion. Both sides are permission-filtered inside their own queries, so the union is too."""

    def __init__(self, lexical, dense: DenseSearcher, method: str = "rrf", alpha: float = 0.5, rrf_k: int = 60, depth: int = 50):
        self.lex, self.dense, self.method, self.alpha, self.rrf_k, self.depth = lexical, dense, method, alpha, rrf_k, depth

    def __call__(self, conn, query: str, principal: Principal = ANON, k: int = 20) -> list[dict]:
        return fuse(self.lex(conn, query, principal, self.depth), self.dense(conn, query, principal, self.depth),
                    self.method, self.alpha, self.rrf_k, k)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    ph = k / n
    d = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / d
    h = z * ((ph * (1 - ph) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(max(0.0, c - h), 4), round(min(1.0, c + h), 4))


def probabilities(rows: list[tuple[list[str], set[str]]]) -> dict:
    """Probability that a search succeeds, with Wilson 95% intervals. hit@k: at least one gold document in the top k.
    all@k: every gold document in the top k (multi-hop questions need both supporting documents)."""
    n, out = len(rows), {}
    for k in (1, 5, 20):
        for name, ok in (("hit", lambda r, p, k=k: bool(set(r[:k]) & p)), ("all", lambda r, p, k=k: bool(p) and p <= set(r[:k]))):
            c = sum(ok(r, p) for r, p in rows)
            out[f"P({name}@{k})"] = {"p": round(c / n, 4), "ci95": wilson(c, n), "successes": c, "n": n}
    return out


def _metrics(rows: list[tuple[list[str], set[str]]]) -> dict:
    n = len(rows)
    return {"recall@5": round(sum(metrics.recall_at_k(r, p, 5) for r, p in rows) / n, 4),
            "recall@20": round(sum(metrics.recall_at_k(r, p, 20) for r, p in rows) / n, 4),
            "mrr": round(sum(metrics.mrr(r, p) for r, p in rows) / n, 4),
            "ndcg@10": round(sum(metrics.ndcg_at_k(r, p, 10) for r, p in rows) / n, 4)}


def main_dense_eval(root: Path, size: int, seed: int, ef_search: int, calib: int = 100) -> int:
    """Each method alone and fused (RRF, weighted sum). The weighted-sum alpha is chosen on the first `calib` queries only;
    every method is then reported on the remaining held-out queries."""
    from .lexical import Bm25Searcher
    queries = list(json.load(open(root / f"data/build/{size}_seed{seed}/eval_queries.json")).values())
    lex = Bm25Searcher(root / f"data/build/{size}_seed{seed}/bm25")
    dense = DenseSearcher(ef_search=ef_search)
    depth, lat_l, lat_d = 50, [], []
    cache = []
    with connect() as conn:
        for q in queries[:2]:
            lex(conn, q["query"], ANON, depth); dense(conn, q["query"], ANON, depth)           # warm-up
        for q in queries:
            t = time.perf_counter(); lr = lex(conn, q["query"], ANON, depth); lat_l.append((time.perf_counter() - t) * 1000)
            t = time.perf_counter(); dr = dense(conn, q["query"], ANON, depth); lat_d.append((time.perf_counter() - t) * 1000)
            cache.append((lr, dr, set(q["positives"])))
    ids = lambda res: [r["doc_id"] for r in res]
    alphas = [round(a / 10, 1) for a in range(1, 10)]

    def run(rows, method, alpha=0.5):
        if method == "bm25": return _metrics([(ids(l)[:20], p) for l, d, p in rows])
        if method == "dense": return _metrics([(ids(d)[:20], p) for l, d, p in rows])
        return _metrics([(ids(fuse(l, d, method, alpha)), p) for l, d, p in rows])

    def run_rows(rows, method, alpha=0.5):
        if method == "bm25": return [(ids(l)[:20], p) for l, d, p in rows]
        if method == "dense": return [(ids(d)[:20], p) for l, d, p in rows]
        return [(ids(fuse(l, d, method, alpha)), p) for l, d, p in rows]

    cal, test = cache[:calib], cache[calib:]
    sweep = {a: run(cal, "wsum", a) for a in alphas}
    best = max(alphas, key=lambda a: (sweep[a]["ndcg@10"], sweep[a]["recall@20"]))
    table = {"bm25": run(test, "bm25"), "dense": run(test, "dense"), "hybrid_rrf": run(test, "rrf"),
             f"hybrid_wsum(alpha={best})": run(test, "wsum", best)}
    grid = {f"{int(a * 100)}/{int(round((1 - a) * 100))}": a for a in (1.0, 0.9, 0.7, 0.5, 0.3, 0.0)}      # dense%/bm25%
    fixed = {"all_300": {n: run(cache, "wsum", a) for n, a in grid.items()},
             "heldout_200": {n: run(test, "wsum", a) for n, a in grid.items()}}
    prob = {"all_300": {n: probabilities(run_rows(cache, "wsum", a)) for n, a in grid.items()},
            "heldout_200": {n: probabilities(run_rows(test, "wsum", a)) for n, a in grid.items()}}
    prob["all_300"]["rrf"] = probabilities(run_rows(cache, "rrf")); prob["heldout_200"]["rrf"] = probabilities(run_rows(test, "rrf"))
    lat = lambda x: {"p50": round(sorted(x)[len(x) // 2], 1), "p95": round(sorted(x)[int(len(x) * .95)], 1)}
    res = {"size": size, "queries_total": len(queries), "calibration_queries": len(cal), "heldout_queries": len(test), "model": MODEL,
           "ef_search": ef_search, "chosen_alpha": best, "alpha_sweep_on_calibration(ndcg@10)": {a: sweep[a]["ndcg@10"] for a in alphas},
           "heldout_results": table, "fixed_weights_dense_pct/bm25_pct": fixed, "search_success_probabilities": prob, "latency_ms": {"bm25": lat(lat_l), "dense_incl_query_embedding": lat(lat_d)}, "api_calls": 0}
    print(json.dumps(res, indent=1))
    (root / "results").mkdir(exist_ok=True)
    json.dump(res, open(root / f"results/dense_compare_{size}_seed{seed}.json", "w"), indent=1)
    return 0
