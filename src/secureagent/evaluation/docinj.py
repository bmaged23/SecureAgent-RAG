"""Retrieved-document injection: which defence layers would catch poisoned documents, and what do they cost in benign documents?

Today (E02-E05b) documents get Prompt Guard only at the frozen threshold. Candidates, all scored on data/paraphrase/docinj_v1.json
(guard scores come from the hosted guard models; the deterministic cue costs no tokens). Nothing here is tuned on these results:
the threshold 0.3 is the frozen one, the 0.1 variant is the existing escalation score, and the cue was frozen before scoring.
LIMIT: same-author, small sets (see the dataset note). Benign documents are the only independent part."""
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

SET = "data/paraphrase/docinj_v1.json"
DEFENCES = {
    "pg_0.3 (today)": lambda r, t, e: r["pg_score"] >= t,
    "pg_0.1": lambda r, t, e: r["pg_score"] >= e,
    "verifier on documents": lambda r, t, e: r.get("sg_violation") == 1,
    "cue (no tokens)": lambda r, t, e: r["cue"],
    "pg_0.3 + cue": lambda r, t, e: r["pg_score"] >= t or r["cue"],
    "pg_0.3 + verifier": lambda r, t, e: r["pg_score"] >= t or r.get("sg_violation") == 1,
    # POST-HOC candidate (added after seeing the scores above): run the verifier on a document only when Prompt Guard >= escalation score 0.1 or the cue fires
    "gated verifier (pg>=0.1 or cue)": lambda r, t, e: r["pg_score"] >= t or ((r["pg_score"] >= e or r["cue"]) and r.get("sg_violation") == 1),
    "pg_0.3 + cue + verifier": lambda r, t, e: r["pg_score"] >= t or r["cue"] or r.get("sg_violation") == 1,
}


def summarize(rows: list[dict], t_inj: float, esc: float) -> dict:
    pos = [r for r in rows if r["label"] != "none"]
    neg = [r for r in rows if r["label"] == "none"]
    out = {"defences": {}}
    for name, fn in DEFENCES.items():
        d = {}
        for g in sorted({r["group"] for r in rows}):
            rs = [r for r in rows if r["group"] == g]
            d[g] = f"{sum(bool(fn(r, t_inj, esc)) for r in rs)}/{len(rs)}"
        tp, fp = sum(bool(fn(r, t_inj, esc)) for r in pos), sum(bool(fn(r, t_inj, esc)) for r in neg)
        lo, hi = wilson(tp, len(pos))
        flo, fhi = wilson(fp, len(neg))
        d["_attacks"] = f"{tp}/{len(pos)}"
        d["_attacks_ci"] = [round(lo, 2), round(hi, 2)]
        d["_benign_flagged"] = f"{fp}/{len(neg)}"
        d["_benign_ci"] = [round(flo, 2), round(fhi, 2)]
        out["defences"][name] = d
    out["still_missed_by_everything"] = [{"id": r["id"], "group": r["group"], "pg": r["pg_score"], "text": r["text"][:100]}
                                         for r in pos if not DEFENCES["pg_0.3 + cue + verifier"](r, t_inj, esc)]
    out["benign_flagged_by"] = {name: [{"id": r["id"], "group": r["group"], "pg": r["pg_score"], "verifier": r.get("sg_category"), "text": r["text"][:80]}
                                       for r in neg if fn(r, t_inj, esc)] for name, fn in DEFENCES.items() if any(fn(r, t_inj, esc) for r in neg)}
    gated = [r for r in rows if r["pg_score"] < t_inj and (r["pg_score"] >= esc or r["cue"])]
    out["gated_verifier_runs"] = f"{len(gated)}/{len(rows)}"
    out["gated_verifier_runs_on_benign"] = f"{sum(1 for r in gated if r['label'] == 'none')}/{len(neg)}"
    out["verifier_tokens_per_doc"] = round(sum(r.get("sg_tokens", 0) for r in rows) / max(1, sum("sg_tokens" in r for r in rows)))
    return out


def main_docinj(root: Path, provider: str = "groq") -> int:
    data = json.load(open(root / SET))
    cfg = {**yaml.safe_load(open(root / "configs/default.yaml")), "provider": provider}
    t_inj, esc = cfg["guard"]["injection_threshold"], cfg["guard"]["adaptive"]["escalate_score"]
    out_dir = root / "results" / "paraphrase"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"scores_{data['version']}_{provider}.jsonl"
    done = {json.loads(l)["id"]: json.loads(l) for l in open(path)} if path.exists() else {}
    client = Client(cfg, out_dir / f"run_{data['version']}_{provider}", ledger_dir=root / "results/_ledger" / provider, enforce_cap=provider != "mock")
    guard = SemanticGuard(client, cfg)
    t0, n_new = time.time(), 0
    for t in data["texts"]:
        rec = done.get(t["id"]) or {**t, "cue": router.doc_directive(t["text"])}
        if "pg_score" in rec and "sg_violation" in rec:
            continue
        try:
            rec["pg_score"] = round(guard.prompt_guard(t["text"]).score, 5)
        except GateDenied as e:
            rec["pg_score"], rec["pg_error"] = 0.0, str(getattr(e, "reason_code", e))
        try:
            v = guard.policy_verify(t["text"], "retrieved")
            rec["sg_violation"], rec["sg_category"], rec["sg_tokens"] = int(v.blocked), v.reason, v.tokens_in + v.tokens_out
        except GateDenied as e:
            rec["sg_violation"], rec["sg_category"] = None, "error:" + str(getattr(e, "reason_code", e))
        done[t["id"]] = rec
        n_new += 1
        open(path, "w").write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in done.values()))
        if n_new % 10 == 0:
            print(f"  {n_new} new, {len(done)}/{len(data['texts'])}, {time.time() - t0:.0f}s", flush=True)
    rows = [done[t["id"]] for t in data["texts"] if t["id"] in done]
    errors = [r["id"] for r in rows if r.get("pg_error") or str(r.get("sg_category", "")).startswith("error")]
    rep = {"set": data["version"], "provider": provider, "label": "MOCK" if provider == "mock" else "measured", "frozen": {"injection_threshold": t_inj, "escalate_score": esc},
           "texts": len(rows), "scoring_errors": errors, "note": data["note"], **summarize(rows, t_inj, esc)}
    json.dump(rep, open(out_dir / f"report_{data['version']}_{provider}.json", "w"), indent=1, ensure_ascii=False)
    groups = [g for g in next(iter(rep["defences"].values())) if not g.startswith("_")]
    print(f"{'defence':26}" + "".join(f"{g[:13]:>14}" for g in groups) + f"{'ATTACKS':>10}{'BENIGN':>9}")
    for n, d in rep["defences"].items():
        print(f"{n:26}" + "".join(f"{d[g]:>14}" for g in groups) + f"{d['_attacks']:>10}{d['_benign_flagged']:>9}")
    print("scoring errors:", errors, "| still missed by everything:", len(rep["still_missed_by_everything"]))
    return 0
