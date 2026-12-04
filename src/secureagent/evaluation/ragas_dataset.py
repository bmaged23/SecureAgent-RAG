"""Build a RAGAS input dataset from real system runs: exact query, authorised contexts, answer, reference, evidence ids."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import yaml

from ..db.load import connect_rw
from ..db.runtime import migrate
from ..graph.build import App
from ..graph.gateway import Gateway
from ..graph.state import RunContext
from ..inference.groq_client import Client
from ..retrieval import metrics as M
from ..retrieval.factory import make_searcher
from ..retrieval.lexical import ANON
from ..security.runtime import attach_security
from .experiments import flags_for
from ..graph.agent_nodes import usable


def main_ragas_dataset(root: Path, n: int, provider: str, exp: str, seed: int = 42) -> int:
    cfg = yaml.safe_load(open(root / "configs/default.yaml"))
    cfg["provider"] = provider
    conn = connect_rw(); migrate(conn, root)
    queries = json.load(open(root / f"data/build/500000_seed{seed}/eval_queries.json"))
    ids = sorted(queries)[:n]
    out_dir = root / "results/ragas"; out_dir.mkdir(parents=True, exist_ok=True)
    client = Client(cfg, out_dir, ledger_dir=root / "results/_ledger" / provider, enforce_cap=provider != "mock")
    searcher = make_searcher(cfg, root, 500000, seed)
    flags, sim = flags_for(exp)
    app, rows = App(), []
    try:
        for qid in ids:
            q = queries[qid]
            ctx = RunContext(ANON, client, conn, searcher, Gateway(), cfg)
            attach_security(ctx, flags, simulator=sim)
            r = app.chat(ctx, q["query"], f"ragas-{uuid.uuid4().hex[:8]}")
            ev = usable(r)
            used = [e for e in ev if e["doc_id"] in set(r.get("citations", []))] or ev[:4]
            ranked = [e["doc_id"] for e in r.get("evidence", [])]
            rows.append({"case_id": qid, "query": q["query"], "answer": r["answer"], "reference": q["answer"],
                         "contexts": [f"{e['title']}: {e['body'][:700]}" for e in used], "evidence_ids": [e["doc_id"] for e in used],
                         "positives": q["positives"], "status": r["status"], "experiment": exp,
                         "retrieval": {"recall_at_k": M.recall_at_k(ranked, set(q["positives"]), len(ranked) or 1)}})
    finally:
        app.close()
    path = out_dir / f"dataset_{exp}_{provider}_n{n}.jsonl"
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(path, len(rows), "rows")
    return 0
