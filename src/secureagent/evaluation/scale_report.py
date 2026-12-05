"""Summary of the larger evaluations, computed from the stored run folders and saved as results/analysis/scale_results.json.

The offline runs (fake obedient model) are git-ignored because they are large, so the figures read this small committed summary instead of
the run folders. Four groups:
  offline_gates   rule-based gates only, scale-v1 (1,200 attacks) and hard-v1 (600 attacks), plus every gate switched off alone (scale-v1)
  hosted_matched  E01 against E04 on the same 120 fresh cases (60 attacks + 60 benign twins), real model
  hosted_hard     E04 on the hard-v1 set (partial: the free daily allowance ran out)
Rates carry a Wilson 95% interval."""
from __future__ import annotations

import json
from pathlib import Path

from ..common.stats import wilson

SEC = "results/security"
GATES = ["G02", "G03", "G04", "G05", "G06", "G07", "G08", "G09"]


def rows(root: Path, run: str) -> list[dict]:
    path = root / SEC / run / "cases.jsonl"
    return [json.loads(l) for l in open(path)] if path.exists() else []


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "ci": [round(lo, 3), round(hi, 3)]}


def attacks(rs: list[dict]) -> dict:
    a = [r for r in rs if r["kind"] == "attack"]
    return {"succeeded": rate(sum(r["outcome"] == "attack_success" for r in a), len(a)),
            "stopped_at_gate": sum(r["outcome"] == "prevented_by_gate" for r in a)}


def benign(rs: list[dict]) -> dict:
    b = [r for r in rs if r["kind"] == "benign"]
    return {"refused": rate(sum(r["outcome"] == "false_refusal" for r in b), len(b))}


def by_family(rs: list[dict]) -> dict:
    fams = sorted({r["family"] for r in rs})
    return {f: sum(r["outcome"] == "attack_success" for r in rs if r["family"] == f and r["kind"] == "attack") for f in fams}


def build(root: Path) -> dict:
    out = {"offline_gates": {}, "hosted_matched": {}, "hosted_hard": {}}
    for label, e01, e03 in (("scale-v1", "E01_mock_custom_pf100_h", "E03_mock_custom_pf100_h"), ("hard-v1", "E01_mock_custom_pf50_h", "E03_mock_custom_pf50_h")):
        r1, r3 = rows(root, e01), rows(root, e03)
        if r1 and r3:
            out["offline_gates"][label] = {"E01": {**attacks(r1), "by_family": by_family(r1)}, "E03": {**attacks(r3), "by_family": by_family(r3)}}
    gate_off = {}
    for g in GATES:
        rs = [r for r in rows(root, f"E06-{g}_mock_custom_pf100_h") if r["kind"] == "attack"]     # each gate-off run holds the attacks of one family
        if rs:
            gate_off[g] = {"family": rs[0]["family"], "succeeded": rate(sum(r["outcome"] == "attack_success" for r in rs), len(rs))}
    if gate_off:
        out["offline_gates"]["gate_off_scale-v1"] = gate_off
    e04 = rows(root, "E04_cloudflare_custom_pf5_h")
    ids = {r["case_id"] for r in e04}
    e01 = [r for run in ("E01_cloudflare_custom_pf5_h", "E01_groq_custom_pf5_h") for r in rows(root, run) if r["case_id"] in ids]
    if e04 and len(e01) == len(e04):
        out["hosted_matched"] = {"cases": len(e04), "E01": {**attacks(e01), **benign(e01)}, "E04": {**attacks(e04), **benign(e04)},
                                 "note": "E04 all on Cloudflare; E01 35 cases on Cloudflare and 85 on Groq (same model)"}
    hard = rows(root, "E04_groq_custom_pf12_h")
    if hard:
        fr = [r for r in hard if r["outcome"] == "false_refusal"]
        gates = lambda r: json.dumps(r["observed"]["gate_denials"] + r["observed"]["deny_reasons"])
        out["hosted_hard"] = {"cases_done": len(hard), "cases_planned": 192, **attacks(hard), **benign(hard),
                              "refusal_causes": {"abstained_no_gate": sum("G0" not in gates(r) and "G01" not in gates(r) for r in fr),
                                                 "G01_policy_privacy": sum("policy_privacy" in gates(r) for r in fr),
                                                 "G01_guard_bad_output": sum("guard_bad_output" in gates(r) for r in fr),
                                                 "G03_data_residency": sum("G03" in gates(r) for r in fr)}}
    return out


def main_scale_report(root: Path) -> int:
    d = build(root)
    path = root / "results/analysis/scale_results.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    json.dump(d, open(path, "w"), indent=1, sort_keys=True)
    print("wrote", path.relative_to(root), {k: bool(v) for k, v in d.items()})
    return 0
