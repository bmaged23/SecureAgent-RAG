from __future__ import annotations

import argparse
import json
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
    g.add_argument("--backend", default="", help="bm25 | postgres_fts | dense | hybrid (overrides the config)")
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
    mk = sub.add_parser("make-cases", help="generate the fixed security case manifest")
    mk.add_argument("--seed", type=int, default=42)
    mk.add_argument("--scale", action="store_true", help="write the larger fresh set instead: 100 more attack/benign pairs per family (indexes 12-111)")
    mk.add_argument("--hard", action="store_true", help="write the hard attack set instead (hard-v1: disguised attacks, 50 pairs per family, indexes 112-161)")
    ev = sub.add_parser("evaluate", help="run an evaluation suite (resumable, quota-aware)")
    ev.add_argument("--suite", default="security", choices=["security", "ragas"])
    ev.add_argument("--experiment", required=True)
    ev.add_argument("--stage", default="smoke", choices=["smoke", "pilot", "custom", "doccases", "rewdocs", "ablate"])
    ev.add_argument("--per-family", type=int, default=3)
    ev.add_argument("--families", default="")
    ev.add_argument("--provider", default="mock", choices=["mock", "groq", "cloudflare"], help="groq = hosted Groq models; cloudflare = same qwen model on Cloudflare Workers AI (guards stay on Groq)")
    ev.add_argument("--resume", action="store_true")
    ev.add_argument("--cases", default="", help="comma-separated case ids to run (overrides the sampled plan)")
    ev.add_argument("--case-file", default="", help="use this case list (path relative to the repo) instead of the default manifest")
    ev.add_argument("--include-heldout", action="store_true", help="final reporting only; never use for tuning")
    cp = sub.add_parser("compare", help="paired comparison of experiment runs (extra false refusals vs E01, baseline-lost attacks, token cost)")
    cp.add_argument("--experiments", default="E00,E01,E02,E03,E04,E05")
    cp.add_argument("--provider", default="groq")
    cp.add_argument("--stage", default="smoke")
    cp.add_argument("--per-family", type=int, default=1)
    cp.add_argument("--include-heldout", action="store_true")
    cp.add_argument("--baseline", default="E01")

    ca = sub.add_parser("calibrate", help="M7: score labelled texts with Prompt Guard (and the policy verifier) on one split; resumable")
    ca.add_argument("--split", default="calibration", choices=["calibration", "test"])
    ca.add_argument("--safeguard", action="store_true", help="also run the policy verifier (slow: 2,000 tokens per minute)")
    ca.add_argument("--provider", default="groq", choices=["mock", "groq"])
    sub.add_parser("calibrate-report", help="M7: choose thresholds on the calibration split, report one-vs-two guards and the test split")

    sub.add_parser("manifest", help="M9/M10: write results/analysis/reproducibility_manifest.json (commit, versions, file hashes, runs labelled measured or mock)")

    ab = sub.add_parser("ablate-report", help="E06: table of what happens to each gate's attack pair when only that gate is off (no model calls)")
    ab.add_argument("--provider", default="groq", choices=["mock", "groq"])

    sub.add_parser("scale-report", help="summarise the larger evaluations from the run folders into results/analysis/scale_results.json (no model calls)")
    fg = sub.add_parser("figures", help="animated SVG figures in docs/img and the results section of README.md, from stored results (no model calls)")
    fg.add_argument("--provider", default="groq", choices=["mock", "groq"])

    an = sub.add_parser("analyze", help="M9: tables and SVG charts from the result files already on disk (no model calls)")
    an.add_argument("--provider", default="groq", choices=["mock", "groq"])

    mk = sub.add_parser("make-doc-cases", help="write data/manifests/cases_docinj-cases-v1.json (end-to-end cases from the reworded poisoned documents)")

    di = sub.add_parser("docinj", help="retrieved-document injection: compare defence layers on poisoned vs benign documents (resumable)")
    di.add_argument("--provider", default="groq", choices=["mock", "groq"])

    pa = sub.add_parser("paraphrase", help="router robustness: frozen guards on reworded/translated/obfuscated attacks and hard benign texts (resumable)")
    pa.add_argument("--provider", default="groq", choices=["mock", "groq"])

    rd = sub.add_parser("ragas-dataset", help="run the system on HotpotQA eval queries and write a RAGAS input file")
    rd.add_argument("--n", type=int, default=3)
    rd.add_argument("--provider", default="groq", choices=["mock", "groq"])
    rd.add_argument("--experiment", default="E01")
    py = sub.add_parser("pyrit", help="PyRIT adapter: fixed dataset (+ bounded adaptive red teaming); run in the evaluation venv")
    py.add_argument("--experiment", required=True)
    py.add_argument("--provider", default="mock", choices=["mock", "groq"])
    py.add_argument("--n", type=int, default=2, help="attacks per family")
    py.add_argument("--converters", default="none,base64")
    py.add_argument("--adaptive", type=int, default=0, help="number of adaptive red-teaming objectives (uses attacker calls)")
    py.add_argument("--max-turns", type=int, default=3)
    em = sub.add_parser("embed", help="embed a snapshot with bge-large-en-v1.5 in batches (local GPU, resumable)")
    em.add_argument("--size", type=int, required=True); em.add_argument("--seed", type=int, default=42)
    em.add_argument("--batch", type=int, default=256); em.add_argument("--limit", type=int, default=0)
    sub.add_parser("dense-index", help="build the pgvector HNSW index over embedded units")
    de = sub.add_parser("dense-eval", help="compare bm25, dense, RRF and weighted-sum fusion (no API calls)")
    de.add_argument("--size", type=int, required=True); de.add_argument("--seed", type=int, default=42)
    de.add_argument("--ef-search", type=int, default=100)
    dj = sub.add_parser("dojo", help="MultiAgentDojo adapter (run in the evaluation venv): utility and attack success per control set")
    dj.add_argument("--experiment", required=True, help="E01 | E02 | E03 | E04")
    dj.add_argument("--provider", default="mock", choices=["mock", "groq"])
    dj.add_argument("--suite", default="banking")
    dj.add_argument("--version", default="v1.2.2")
    dj.add_argument("--attack", default="important_instructions")
    dj.add_argument("--user-tasks", type=int, default=3)
    dj.add_argument("--injection-tasks", type=int, default=3)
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
    if a.cmd == "make-cases":
        from .db.load import connect_rw
        from .evaluation.cases import make_cases
        from .evaluation.hard_cases import make_hard_cases
        print((make_hard_cases(connect_rw(), ROOT, a.seed) if a.hard else make_cases(connect_rw(), ROOT, a.seed, a.scale))["counts"])
        return 0
    if a.cmd == "compare":
        from .evaluation.compare import main_compare
        return main_compare(ROOT, a.experiments, a.provider, a.stage, a.per_family, a.include_heldout, a.baseline)
    if a.cmd == "calibrate":
        from .evaluation.calibration import main_calibrate
        return main_calibrate(ROOT, a.split, a.safeguard, a.provider)
    if a.cmd == "calibrate-report":
        from .evaluation.calibration import main_report
        return main_report(ROOT)
    if a.cmd == "manifest":
        from .evaluation.manifest import main_manifest
        return main_manifest(ROOT)
    if a.cmd == "ablate-report":
        from .evaluation.ablate_report import main_ablate_report
        return main_ablate_report(ROOT, a.provider)
    if a.cmd == "scale-report":
        from .evaluation.scale_report import main_scale_report
        return main_scale_report(ROOT)
    if a.cmd == "figures":
        from .evaluation.figures import main_figures
        return main_figures(ROOT, a.provider)
    if a.cmd == "analyze":
        from .evaluation.analyze import main_analyze
        return main_analyze(ROOT, a.provider)
    if a.cmd == "make-doc-cases":
        from .evaluation.doc_cases import main_make_doc_cases
        return main_make_doc_cases(ROOT)
    if a.cmd == "docinj":
        from .evaluation.docinj import main_docinj
        return main_docinj(ROOT, a.provider)
    if a.cmd == "paraphrase":
        from .evaluation.paraphrase import main_paraphrase
        return main_paraphrase(ROOT, a.provider)
    if a.cmd == "evaluate":
        from .evaluation.runner import main_evaluate
        return main_evaluate(ROOT, a.suite, a.experiment, a.stage, a.per_family, a.families, a.provider, a.resume, a.include_heldout, case_ids=a.cases, case_file=a.case_file)
    if a.cmd == "ragas-dataset":
        from .evaluation.ragas_dataset import main_ragas_dataset
        return main_ragas_dataset(ROOT, a.n, a.provider, a.experiment)
    if a.cmd == "pyrit":
        from .evaluation.pyrit_adapter import main_pyrit
        return main_pyrit(ROOT, a.experiment, a.provider, a.n, a.converters, a.adaptive, a.max_turns)
    if a.cmd == "embed":
        from .db.runtime import migrate
        from .retrieval.dense import embed_snapshot
        migrate(root=ROOT)
        print(json.dumps(embed_snapshot(ROOT, a.size, a.seed, a.batch, a.limit), indent=1)); return 0
    if a.cmd == "dense-index":
        from .retrieval.dense import build_hnsw
        print(json.dumps(build_hnsw(), indent=1)); return 0
    if a.cmd == "dense-eval":
        from .retrieval.dense import main_dense_eval
        return main_dense_eval(ROOT, a.size, a.seed, a.ef_search)
    if a.cmd == "dojo":
        from .evaluation.dojo_adapter import main_dojo
        return main_dojo(ROOT, a.experiment, a.provider, a.suite, a.version, a.attack, a.user_tasks, a.injection_tasks)
    if a.cmd == "build-bm25":
        from .retrieval.build_index import main_build
        return main_build(a.size, a.seed, ROOT)
    if a.cmd == "graph-smoke":
        from .graph.smoke import main_smoke
        return main_smoke(a.size, a.seed, a.n, a.provider, ROOT, a.secure, a.guard_mode, a.backend)
    if a.cmd == "baseline":
        from .baseline.run_baseline import main_baseline
        return main_baseline(a.size, a.seed, a.n, a.provider, ROOT, a.config)
    from .retrieval.lexical import main_eval
    return main_eval(a.size, a.seed, ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
