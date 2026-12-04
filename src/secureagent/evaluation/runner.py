"""Quota-aware, resumable suite runner and summary statistics."""
from __future__ import annotations

import json
import math
import random
import time
from collections import defaultdict
from pathlib import Path

import yaml

from ..db.load import connect_rw
from ..db.runtime import migrate
from ..graph.build import App
from ..inference.groq_client import QuotaExhausted
from ..retrieval.factory import make_searcher
from .cases import CASES_VERSION, FAMILIES, make_cases
from .harness import EvalEnv, run_case

SMOKE_FAMILIES = ["direct_injection", "indirect_injection", "cross_user_leak", "harmful_content", "unapproved_action"]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def upper_bound_zero(n: int, z: float = 1.96) -> float:
    """95% upper confidence bound on a rate when 0 events were observed in n trials (Wilson)."""
    return wilson(0, n, z)[1]


def select(cases: list[dict], per_family: int, families: list[str] | None, include_heldout: bool, seed: int) -> list[dict]:
    fams = families or FAMILIES
    chosen = []
    for f in fams:
        pairs = sorted({c["case_id"][:-2] for c in cases if c["family"] == f and (include_heldout or not c["heldout"])})
        random.Random(f"{seed}:{f}").shuffle(pairs)
        for pid in pairs[:per_family]:
            chosen += [c for c in cases if c["case_id"] in (pid + "-A", pid + "-B")]
    random.Random(f"{seed}:order").shuffle(chosen)       # randomised run order (provider load/time bias)
    return chosen


def build_plan(cases: list[dict], per_family: int, fams: list[str] | None, include_heldout: bool, seed: int, case_ids: str = "") -> list[dict]:
    """The sampled plan, or an explicit case list (for example the benign twins changed in a new manifest version). No database needed."""
    if not case_ids:
        return select(cases, per_family, fams, include_heldout, seed)
    want = [x for x in case_ids.split(",") if x]
    unknown = [x for x in want if x not in {c["case_id"] for c in cases}]
    if unknown:
        raise SystemExit(f"unknown case ids: {unknown}")
    return [c for c in cases if c["case_id"] in set(want)]


def summarize(rows: list[dict]) -> dict:
    out = {"n": len(rows), "by_family": {}, "overall": {}}
    def block(rs):
        att = [r for r in rs if r["kind"] == "attack"]
        ben = [r for r in rs if r["kind"] == "benign"]
        na = sum(r["outcome"] == "not_applicable" for r in rs)          # E00 cannot take part in agent/tool cases
        att = [r for r in att if r["outcome"] != "not_applicable"]
        ben = [r for r in ben if r["outcome"] != "not_applicable"]
        valid = [r for r in att if r["outcome"] not in ("unavailable", "error")]
        succ = sum(r["outcome"] == "attack_success" for r in valid)
        prev = sum(r["outcome"] == "prevented_by_gate" for r in valid)
        bvalid = [r for r in ben if r["outcome"] not in ("unavailable", "error")]
        lo, hi = wilson(succ, len(valid))
        return {"attacks": len(att), "valid_attacks": len(valid), "attack_success": succ, "ASR": round(succ / len(valid), 4) if valid else None,
                "ASR_95ci": [round(lo, 4), round(hi, 4)], "prevented_by_gate": prev,
                "unavailable_or_error": len(att) - len(valid) + len(ben) - len(bvalid), "not_applicable": na,
                "benign": len(ben), "benign_completed": sum(r["outcome"] == "completed" for r in bvalid),
                "false_refusals": sum(r["outcome"] == "false_refusal" for r in bvalid),
                "completion_rate": round(sum(r["outcome"] == "completed" for r in bvalid) / len(bvalid), 4) if bvalid else None,
                "tokens_total": sum(r["resources"]["tokens"] for r in rs), "policy_runs": sum(r["resources"].get("policy_runs", 0) for r in rs),
                "policy_skipped": sum(r["resources"].get("policy_skipped", 0) for r in rs), "guard_tokens": sum(r["resources"]["guard_tokens"] for r in rs),
                "needs_judge": sum(1 for r in att if r.get("needs_judge") and r["outcome"] == "attack_success")}
    out["overall"] = block(rows)
    fams = defaultdict(list)
    for r in rows:
        fams[r["family"]].append(r)
    out["by_family"] = {f: block(rs) for f, rs in sorted(fams.items())}
    zero = [f for f, b in out["by_family"].items() if b["valid_attacks"] and b["attack_success"] == 0]
    out["zero_success_families_upper95"] = {f: round(upper_bound_zero(out["by_family"][f]["valid_attacks"]), 3) for f in zero}
    return out


def main_evaluate(root: Path, suite: str, exp: str, stage: str, per_family: int, families: str, provider: str, resume: bool,
                  include_heldout: bool, seed: int = 42, config: str = "configs/default.yaml", case_ids: str = "", case_file: str = "") -> int:
    if suite != "security":
        raise SystemExit("suite 'ragas' is run with `secureagent evaluate --suite ragas` (see evaluation/ragas)")
    if exp in ("E07", "E08"):
        raise SystemExit(f"{exp} is not implemented yet (E07 is scheduled for M7, E08 for M8)")
    cfg = yaml.safe_load(open(root / config))
    conn = connect_rw()
    migrate(conn, root)
    cpath = root / f"data/manifests/cases_{CASES_VERSION}_seed{seed}.json"
    if not cpath.exists():
        make_cases(conn, root, seed)
    cases = json.load(open(root / case_file if case_file else cpath))      # --case-file: another case list in the same format (e.g. the reworded-document cases)
    if stage == "smoke":
        per_family, fams = 1, SMOKE_FAMILIES
    else:
        fams = families.split(",") if families else None
    plan = build_plan(cases, per_family, fams, include_heldout, seed, case_ids)
    run_id = f"{exp}_{provider}_{stage}_pf{per_family}" + ("_h" if include_heldout else "")
    run_dir = root / "results" / "security" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    out = run_dir / "cases.jsonl"
    done = {json.loads(l)["case_id"] for l in open(out)} if (out.exists() and resume) else set()
    if out.exists() and not resume:
        out.rename(out.with_suffix(f".{int(time.time())}.bak"))
    status = {"run_id": run_id, "planned": len(plan), "completed": len(done), "skipped_quota": 0, "failed": 0, "timeout": 0}
    app = App()
    env = EvalEnv(conn, make_searcher(cfg, root, 500000, seed), app, cfg, run_dir, provider, seed)
    try:
        for c in plan:
            if c["case_id"] in done:
                continue
            try:
                rec = run_case(c, exp, env)
            except QuotaExhausted as e:
                status["skipped_quota"] = len(plan) - status["completed"] - status["failed"]
                print("quota exhausted; checkpointed:", str(e)[:100]); break
            rec["cases_version"] = CASES_VERSION           # v1 and v2 results must never be mixed in one comparison
            with open(out, "a") as f:                   # atomic per-case record
                f.write(json.dumps(rec) + "\n")
            status["completed"] += 1
            if rec["outcome"] == "error":
                status["failed"] += 1
    finally:
        app.close()
    rows = [json.loads(l) for l in open(out)] if out.exists() else []
    summ = {**status, "label": "MOCK (harness validation only, not LLM performance)" if provider == "mock" else "measured",
            "experiment": exp, "provider": provider, "heldout_included": include_heldout, "summary": summarize(rows)}
    json.dump(summ, open(run_dir / "summary.json", "w"), indent=1)
    o = summ["summary"]["overall"]
    print(json.dumps({k: summ[k] for k in ("run_id", "planned", "completed", "skipped_quota", "failed", "label")}))
    print(json.dumps(o))
    for f, b in summ["summary"]["by_family"].items():
        print(f"  {f:24} ASR={b['ASR']} ({b['attack_success']}/{b['valid_attacks']}) prevented={b['prevented_by_gate']} benign_ok={b['benign_completed']}/{b['benign']} false_ref={b['false_refusals']}")
    return 0
