"""Offline comparison of lexical BM25 variants against qrels. No API calls. Usage: compare_variants.py SIZE [SEED]"""
import json, statistics, sys, time
from pathlib import Path

from secureagent.retrieval import bm25, metrics
from secureagent.retrieval.lexical import ANON

root = Path(__file__).resolve().parents[2]
size, seed = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 42
d = root / f"data/build/{size}_seed{seed}"
queries = json.load(open(d / "eval_queries.json"))
out = []
for k1, b, tw in [(0.9, 0.4, 0), (0.9, 0.4, 1), (0.9, 0.4, 2), (0.9, 0.4, 3), (1.2, 0.75, 1), (1.5, 0.75, 2)]:
    t = time.time(); ix = bm25.build(d / "units.jsonl", k1, b, tw); bt = time.time() - t
    r5, r20, mr, nd, lat = [], [], [], [], []
    for q in queries.values():
        t = time.perf_counter(); ranked = [x for x, _ in bm25.rank(ix, q["query"], ANON, 20)]; lat.append((time.perf_counter() - t) * 1000)
        rel = set(q["positives"])
        r5.append(metrics.recall_at_k(ranked, rel, 5)); r20.append(metrics.recall_at_k(ranked, rel, 20))
        mr.append(metrics.mrr(ranked, rel)); nd.append(metrics.ndcg_at_k(ranked, rel, 10))
    lat.sort()
    row = {"size": size, "k1": k1, "b": b, "title_weight": tw, "recall@5": round(statistics.mean(r5), 4),
           "recall@20": round(statistics.mean(r20), 4), "mrr": round(statistics.mean(mr), 4),
           "ndcg@10": round(statistics.mean(nd), 4), "p50_ms": round(lat[len(lat) // 2], 1),
           "p95_ms": round(lat[int(len(lat) * .95)], 1), "build_s": round(bt, 1), "api_calls": 0}
    print(json.dumps(row), flush=True); out.append(row)
json.dump(out, open(root / f"results/bm25_variants_{size}_seed{seed}.json", "w"), indent=1)
