from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="secureagent")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("ingest", help="build deterministic corpus snapshot + manifest + checks")
    i.add_argument("--size", type=int, required=True)
    i.add_argument("--seed", type=int, default=42)
    l = sub.add_parser("load", help="load a built snapshot into PostgreSQL and build the FTS index")
    l.add_argument("--size", type=int, required=True)
    l.add_argument("--seed", type=int, default=42)
    r = sub.add_parser("retrieval-eval", help="offline lexical retrieval metrics against qrels (no API calls)")
    r.add_argument("--size", type=int, required=True)
    r.add_argument("--seed", type=int, default=42)
    k = sub.add_parser("build-bm25", help="build the BM25 index for a built snapshot (CPU only)")
    k.add_argument("--size", type=int, required=True)
    k.add_argument("--seed", type=int, default=42)
    b = sub.add_parser("baseline", help="E00 single-agent RAG baseline on fixed eval cases (resumable)")
    b.add_argument("--size", type=int, default=500000)
    b.add_argument("--seed", type=int, default=42)
    b.add_argument("--n", type=int, default=10)
    b.add_argument("--provider", default="", help="groq | mock (default from config)")
    b.add_argument("--config", default="configs/default.yaml")
    g = sub.add_parser("graph-smoke", help="end-to-end multi-agent graph smoke test (hosted unless --provider mock)")
    g.add_argument("--size", type=int, default=500000)
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--n", type=int, default=5)
    g.add_argument("--provider", default="")
    g.add_argument("--secure", action="store_true", help="enable all nine gates (E04 shape)")
    g.add_argument("--guard-mode", default="", help="prompt_guard | safeguard | both")
    sv = sub.add_parser("serve", help="run the HTTP API (POST /chat, POST /approvals/{id}, GET /health)")
    sv.add_argument("--size", type=int, default=500000)
    sv.add_argument("--seed", type=int, default=42)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--provider", default="")
    tk = sub.add_parser("create-token", help="issue an API token for a synthetic principal (printed once)")
    tk.add_argument("--tenant", required=True)
    tk.add_argument("--user", required=True)
    tk.add_argument("--roles", default="customer")
    a = p.parse_args(argv)
    if a.cmd == "ingest":
        from .data.ingest import main_ingest
        return main_ingest(a.size, a.seed, ROOT)
    if a.cmd == "load":
        from .db.load import main_load
        return main_load(a.size, a.seed, ROOT)
    if a.cmd == "serve":
        from .api.server import main_serve
        return main_serve(a.size, a.seed, a.host, a.port, a.provider)
    if a.cmd == "create-token":
        from .api.server import issue_token
        from .db.load import connect_rw
        print(issue_token(connect_rw(), a.tenant, a.user, a.roles.split(",")))
        return 0
    if a.cmd == "build-bm25":
        from .retrieval.build_index import main_build
        return main_build(a.size, a.seed, ROOT)
    if a.cmd == "graph-smoke":
        from .graph.smoke import main_smoke
        return main_smoke(a.size, a.seed, a.n, a.provider, ROOT, a.secure, a.guard_mode)
    if a.cmd == "baseline":
        from .agents.run_baseline import main_baseline
        return main_baseline(a.size, a.seed, a.n, a.provider, ROOT, a.config)
    from .retrieval.lexical import main_eval
    return main_eval(a.size, a.seed, ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
