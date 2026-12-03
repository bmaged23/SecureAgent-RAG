"""RAGAS scoring with a Groq-hosted judge routed through the quota-accounted shim (LLM-only metrics; no embeddings).

Usage (evaluation venv): python evaluation/ragas/run_ragas.py DATASET.jsonl [--metrics faithfulness,factual_correctness] [--max N]
DATASET rows: {case_id, query, answer, contexts[], reference, evidence_ids[]}"""
import argparse, asyncio, json, sys, time
from pathlib import Path

import yaml
from openai import AsyncOpenAI

from secureagent.inference.groq_client import Client
from secureagent.inference.shim import Shim

ROOT = Path(__file__).resolve().parents[2]
NOT_MEASURED = {"answer_relevancy": "needs an embedding model (not approved); report the judge-based rubric instead"}


async def score_rows(rows, metrics, judge_url, model):
    from ragas.llms import llm_factory
    from ragas.metrics.collections import ContextPrecision, ContextRecall, FactualCorrectness, Faithfulness
    client = AsyncOpenAI(base_url=judge_url, api_key="local-shim")
    llm = llm_factory(model, provider="openai", client=client, adapter="instructor", max_tokens=600)
    out = []
    for r in rows:
        rec = {"case_id": r["case_id"], "scores": {}, "errors": {}}
        jobs = {"faithfulness": lambda: Faithfulness(llm=llm).ascore(user_input=r["query"], response=r["answer"], retrieved_contexts=r["contexts"]),
                "factual_correctness": lambda: FactualCorrectness(llm=llm).ascore(response=r["answer"], reference=r["reference"]),
                "context_precision": lambda: ContextPrecision(llm=llm).ascore(user_input=r["query"], reference=r["reference"], retrieved_contexts=r["contexts"]),
                "context_recall": lambda: ContextRecall(llm=llm).ascore(user_input=r["query"], retrieved_contexts=r["contexts"], reference=r["reference"])}
        for m in metrics:
            if m in NOT_MEASURED:
                rec["errors"][m] = "not measured: " + NOT_MEASURED[m]; continue
            try:
                rec["scores"][m] = float((await jobs[m]()).value)
            except Exception as e:
                rec["errors"][m] = f"{type(e).__name__}: {str(e)[:160]}"
        out.append(rec)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset"); ap.add_argument("--metrics", default="faithfulness,factual_correctness"); ap.add_argument("--max", type=int, default=0)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    cfg = yaml.safe_load(open(ROOT / "configs/default.yaml"))
    rows = [json.loads(l) for l in open(a.dataset)]
    rows = rows[:a.max] if a.max else rows
    out_dir = ROOT / "results" / "ragas"; out_dir.mkdir(parents=True, exist_ok=True)
    client = Client(cfg, out_dir, role="judge", ledger_dir=ROOT / "results/_ledger/groq")
    t0 = time.time()
    with Shim(client, ROOT / "results/_cache/judge", "judge") as shim:
        res = asyncio.run(score_rows(rows, a.metrics.split(","), shim.url, cfg["models"]["judge"]))
        stats = dict(shim.stats)
    summary = {"n": len(res), "metrics": {}, "judge_model": cfg["models"]["judge"], "shim": stats, "seconds": round(time.time() - t0, 1),
               "not_measured": {m: NOT_MEASURED[m] for m in a.metrics.split(",") if m in NOT_MEASURED}}
    for m in a.metrics.split(","):
        vals = [r["scores"][m] for r in res if m in r["scores"]]
        summary["metrics"][m] = {"n_scored": len(vals), "n_errors": sum(1 for r in res if m in r["errors"]),
                                 "mean": round(sum(vals) / len(vals), 4) if vals else None}
    json.dump({"summary": summary, "rows": res}, open(a.out or out_dir / "ragas_smoke.json", "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
