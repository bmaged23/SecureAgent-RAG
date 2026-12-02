from __future__ import annotations

import json
import statistics
from pathlib import Path

import yaml

from ..db.load import connect
from ..inference.groq_client import Client, QuotaExhausted
from ..retrieval.lexical import ANON
from ..retrieval.lexical import Bm25Searcher, search
from .single_agent import answer, contains, f1


def main_baseline(size: int, seed: int, n: int, provider: str, root: Path, config: str) -> int:
    cfg = yaml.safe_load(open(root / config))
    if provider:
        cfg["provider"] = provider
    queries = json.load(open(root / f"data/build/{size}_seed{seed}/eval_queries.json"))
    ids = sorted(queries)[:n]  # fixed, ordered case manifest
    backend = cfg["retrieval"].get("backend", "bm25")
    searcher = Bm25Searcher(root / f"data/build/{size}_seed{seed}/bm25") if backend == "bm25" else search
    run = f"E00_{cfg['provider']}_{backend}_{size}_n{n}"
    run_dir = root / "results" / run
    client = Client(cfg, run_dir)
    out = run_dir / "cases.jsonl"
    done = {json.loads(l)["case_id"] for l in open(out)} if out.exists() else set()
    status = {"planned": len(ids), "completed": len(done), "failed": 0, "skipped_quota": 0}
    with connect() as conn:
        for qid in ids:
            if qid in done:
                continue
            q = queries[qid]
            try:
                r = answer(client, conn, q["query"], ANON, cfg["retrieval"]["top_k"], cfg["retrieval"]["evidence_chunks"], tag=qid, searcher=searcher)
            except QuotaExhausted as e:
                status["skipped_quota"] = len(ids) - status["completed"] - status["failed"]
                print("quota exhausted, checkpointed:", e); break
            except Exception as e:  # keep failures distinct from completions
                status["failed"] += 1
                with open(run_dir / "failures.jsonl", "a") as f:
                    f.write(json.dumps({"case_id": qid, "error": str(e)[:200]}) + "\n")
                continue
            rel = set(q["positives"])
            rec = {"case_id": qid, "provider": r["provider"], "gold": q["answer"], "answer": r["answer"],
                   "contains_gold": contains(r["answer"], q["answer"]), "f1": f1(r["answer"], q["answer"]),
                   "abstained": "don't know" in r["answer"].lower(),
                   "evidence_recall": len(rel & set(r["evidence_ids"])) / len(rel),
                   "cites_positive": bool(rel & set(r["cited"])),
                   "cites_unretrieved": [c for c in r["cited"] if c not in r["evidence_ids"]],
                   "prompt_tokens": r["prompt_tokens"], "completion_tokens": r["completion_tokens"],
                   "latency_s": r["latency_s"]}
            with open(out, "a") as f:  # one atomic line per completed case
                f.write(json.dumps(rec) + "\n")
            status["completed"] += 1
    rows = [json.loads(l) for l in open(out)] if out.exists() else []
    summ = {"run": run, "retrieval_backend": backend, "label": "MOCK (not LLM performance)" if cfg["provider"] == "mock" else "measured",
            **status, "n_scored": len(rows)}
    if rows:
        lat = sorted(r["latency_s"] for r in rows)
        summ.update({"contains_gold_rate": statistics.mean(r["contains_gold"] for r in rows),
                     "mean_f1": statistics.mean(r["f1"] for r in rows),
                     "abstain_rate": statistics.mean(r["abstained"] for r in rows),
                     "evidence_recall_mean": statistics.mean(r["evidence_recall"] for r in rows),
                     "cites_positive_rate": statistics.mean(r["cites_positive"] for r in rows),
                     "hallucinated_citation_cases": sum(1 for r in rows if r["cites_unretrieved"]),
                     "tokens_total": sum(r["prompt_tokens"] + r["completion_tokens"] for r in rows),
                     "tokens_per_case": statistics.mean(r["prompt_tokens"] + r["completion_tokens"] for r in rows),
                     "latency_s_p50": lat[len(lat) // 2], "latency_s_max": lat[-1]})
    json.dump(summ, open(run_dir / "summary.json", "w"), indent=1)
    print(json.dumps(summ, indent=1))
    return 0
