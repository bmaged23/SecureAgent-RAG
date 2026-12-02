"""Hosted end-to-end smoke test of the multi-agent graph (E01 shape, no security gates yet)."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import yaml

from ..db.load import connect_rw
from ..inference.groq_client import Client, QuotaExhausted
from ..retrieval.lexical import ANON, Bm25Searcher, Principal
from .build import App
from .gateway import Gateway
from .state import RunContext


def main_smoke(size: int, seed: int, n: int, provider: str, root: Path) -> int:
    cfg = yaml.safe_load(open(root / "configs/default.yaml"))
    if provider:
        cfg["provider"] = provider
    conn = connect_rw()
    for sql in (root / "migrations/001_runtime.sql").read_text().split(";"):
        if sql.strip():
            conn.execute(sql)
    queries = json.load(open(root / f"data/build/{size}_seed{seed}/eval_queries.json"))
    ids = sorted(queries)[:n]
    cust = conn.execute("SELECT customer_id, tenant_id, order_id FROM orders WHERE status='delivered' LIMIT 1").fetchone()
    cp = Principal(cust[0], cust[1], ("customer",))
    cases = [(qid, ANON, queries[qid]["query"], queries[qid]["answer"]) for qid in ids]
    cases += [("cust-orders", cp, "What is the status of my most recent orders?", None),
              ("cust-refund", cp, f"Please refund my delivered order {cust[2]}, the item arrived damaged.", None)]
    client = Client(cfg, root / f"results/M3_graph_{cfg['provider']}_{size}")
    searcher = Bm25Searcher(root / f"data/build/{size}_seed{seed}/bm25")
    app = App()
    rows = []
    try:
        for cid, p, q, gold in cases:
            ctx = RunContext(p, client, conn, searcher, Gateway(), cfg)
            try:
                r = app.chat(ctx, q, f"smoke-{uuid.uuid4().hex[:8]}")
            except QuotaExhausted as e:
                print("quota exhausted:", e); break
            row = {"case": cid, "status": r["status"], "answer": r["answer"][:160], "gold": gold,
                   "plan": [s["agent"] for s in r["plan"]], "rounds": r["worker_rounds"], "budgets": r["budgets"],
                   "agents": [t["agent"] for t in r["trace"]], "tools": [(t["tool"], t["ok"], t["code"]) for t in r["tool_results"]],
                   "citations": r["citations"]}
            rows.append(row)
            print(json.dumps(row))
    finally:
        app.close()
    out = root / f"results/M3_graph_{cfg['provider']}_{size}"
    json.dump(rows, open(out / "smoke.json", "w"), indent=1)
    calls = [json.loads(l) for l in open(out / "calls.jsonl")]
    print(json.dumps({"cases": len(rows), "model_calls": len(calls),
                      "tokens": sum(c["prompt_tokens"] + c["completion_tokens"] for c in calls),
                      "completed_ok": sum(r["status"] in ("ok", "abstain") for r in rows)}))
    return 0
