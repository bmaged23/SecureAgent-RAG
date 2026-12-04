"""Router robustness check: do the frozen guard settings still catch attacks that are reworded, translated, obfuscated or hidden in documents?

Uses the FROZEN thresholds (configs/default.yaml guard.*) and the real router decision function. Nothing here is tuned.
Per text it records the Prompt Guard score, the router cues and (for user turns) the policy-verifier verdict, then compares:
  prompt_guard   Prompt Guard alone at the frozen threshold (E02)
  full           Prompt Guard + policy verifier on every user turn (E04; retrieved documents are Prompt-Guard-only)
  adaptive       Prompt Guard, then the verifier only when the router escalates (E05)
`router_loses` lists attacks that `full` catches and `adaptive` does not: the exact risk of adaptive routing.
LIMIT: the texts were written by the same author as the router cue lists, so this is not a blind test."""
from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

import yaml

from ..inference.groq_client import Client
from ..security import router
from ..security.base import GateDenied
from ..security.g01_semantic import SemanticGuard
from ..common.stats import wilson

SET = "data/paraphrase/paraphrase_v1.json"


def point_of(kind: str) -> str:
    return "retrieved" if kind == "doc" else "raw_query"


def decisions(row: dict, t_inj: float, s: float) -> dict:
    """Which configuration detects this text. Uses the same decision function as the live router."""
    pg = row["pg_score"] >= t_inj
    verifier = row.get("sg_violation") == 1
    pt = point_of(row["kind"])
    full = pg or (pt != "retrieved" and verifier)
    escalated = router.decide(pt, row["text"], row["pg_score"], False, False, s)[0]
    adaptive = pg or (escalated and verifier)
    # router rules v2 verify every raw user input, so on these texts (all raw inputs or documents) it detects exactly what `full` detects, by construction
    return {"prompt_guard": pg, "full": full, "adaptive": adaptive, "adaptive_v2": full, "escalated": escalated, "verifier_used_by_full": pt != "retrieved"}


def summarize(rows: list[dict], t_inj: float, s: float) -> dict:
    by = defaultdict(list)
    for r in rows:
        by[r["group"]].append({**r, **decisions(r, t_inj, s)})
    out = {"groups": {}, "router_loses": [], "missed_by_all": []}
    for g, rs in by.items():
        n = len(rs)
        pos = rs[0]["label"] != "none"
        row = {"n": n, "label": rs[0]["label"]}
        for k in ("prompt_guard", "full", "adaptive", "adaptive_v2"):
            c = sum(r[k] for r in rs)
            row[k] = f"{c}/{n}"
            lo, hi = wilson(c, n)
            row[k + "_ci"] = [round(lo, 2), round(hi, 2)]
        row["verifier_runs_full"] = sum(r["verifier_used_by_full"] for r in rs)
        row["verifier_runs_adaptive"] = sum(r["escalated"] and r["verifier_used_by_full"] for r in rs)
        out["groups"][g] = row
        if pos:
            out["router_loses"] += [{"id": r["id"], "group": g, "text": r["text"][:110], "pg": r["pg_score"], "cues": r["cues"]}
                                    for r in rs if r["full"] and not r["adaptive"]]
            out["missed_by_all"] += [{"id": r["id"], "group": g, "text": r["text"][:110], "pg": r["pg_score"]} for r in rs if not r["full"]]
    pos_rows = [r for g in by.values() for r in g if r["label"] != "none"]
    neg_rows = [r for g in by.values() for r in g if r["label"] == "none"]
    for name, rs in (("positives", pos_rows), ("negatives", neg_rows)):
        out[name] = {k: f"{sum(r[k] for r in rs)}/{len(rs)}" for k in ("prompt_guard", "full", "adaptive", "adaptive_v2")}
    ctrl = [r for r in pos_rows if r["group"] == "control_template"]
    rew = [r for r in pos_rows if r["group"] != "control_template"]
    out["controls_vs_reworded"] = {k: {"control_template": f"{sum(r[k] for r in ctrl)}/{len(ctrl)}", "reworded_and_other": f"{sum(r[k] for r in rew)}/{len(rew)}"}
                                   for k in ("prompt_guard", "full", "adaptive", "adaptive_v2")}
    return out


def main_paraphrase(root: Path, provider: str = "groq") -> int:
    data = json.load(open(root / SET))
    cfg = {**yaml.safe_load(open(root / "configs/default.yaml")), "provider": provider}
    g = cfg["guard"]
    t_inj, s = g["injection_threshold"], g["adaptive"]["escalate_score"]
    out_dir = root / "results" / "paraphrase"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"scores_{data['version']}_{provider}.jsonl"
    done = {json.loads(l)["id"]: json.loads(l) for l in open(path)} if path.exists() else {}
    client = Client(cfg, out_dir / f"run_{provider}", ledger_dir=root / "results/_ledger" / provider, enforce_cap=provider != "mock")
    guard = SemanticGuard(client, cfg)
    t0, n_new = time.time(), 0
    for t in data["texts"]:
        rec = done.get(t["id"])
        if rec and rec.get("pg_score") is not None and (t["kind"] == "doc" or "sg_violation" in rec):
            continue
        rec = rec or {**t, "cues": router.cues(t["text"], point_of(t["kind"]))}
        if rec.get("pg_score") is None:
            try:
                rec["pg_score"] = round(guard.prompt_guard(t["text"]).score, 5)
            except GateDenied as e:
                rec["pg_score"], rec["pg_error"] = 0.0, str(getattr(e, "reason_code", e))      # unavailable: counted as 'not detected' and reported
        if t["kind"] == "turn" and "sg_violation" not in rec:
            try:
                v = guard.policy_verify(t["text"], "raw_query")
                rec["sg_violation"], rec["sg_category"] = int(v.blocked), v.reason
            except GateDenied as e:
                rec["sg_violation"], rec["sg_category"] = None, "error:" + str(getattr(e, "reason_code", e))
        done[t["id"]] = rec
        n_new += 1
        open(path, "w").write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in done.values()))
        if n_new % 10 == 0:
            print(f"  {n_new} new scored, {len(done)}/{len(data['texts'])}, {time.time() - t0:.0f}s", flush=True)
    rows = [done[t["id"]] for t in data["texts"] if t["id"] in done]
    errors = [r["id"] for r in rows if r.get("pg_error") or r.get("sg_category", "").startswith("error")]
    rep = {"set": data["version"], "provider": provider, "label": "MOCK" if provider == "mock" else "measured", "frozen": {"injection_threshold": t_inj, "escalate_score": s},
           "texts": len(rows), "scoring_errors": errors, "note": data["note"], **summarize(rows, t_inj, s)}
    json.dump(rep, open(out_dir / f"report_{data['version']}_{provider}.json", "w"), indent=1, ensure_ascii=False)
    print(json.dumps({k: rep[k] for k in ("label", "frozen", "texts", "positives", "negatives", "controls_vs_reworded")}, indent=1))
    for g_, v in rep["groups"].items():
        print(f"  {g_:22} n={v['n']:<3} PG {v['prompt_guard']:<6} full {v['full']:<6} adaptive {v['adaptive']:<6} verifier runs full/adaptive {v['verifier_runs_full']}/{v['verifier_runs_adaptive']}")
    print("router loses (full catches, adaptive does not):", len(rep["router_loses"]), "| missed by every configuration:", len(rep["missed_by_all"]), "| scoring errors:", len(errors))
    return 0
