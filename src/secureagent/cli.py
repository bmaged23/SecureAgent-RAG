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
    a = p.parse_args(argv)
    if a.cmd == "ingest":
        from .data.ingest import main_ingest
        return main_ingest(a.size, a.seed, ROOT)
    if a.cmd == "load":
        from .db.load import main_load
        return main_load(a.size, a.seed, ROOT)
    from .retrieval.lexical import main_eval
    return main_eval(a.size, a.seed, ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
