"""Reproducibility manifest: what exactly produced the results in this repository.

Records the commit (and whether the working tree was clean), package versions, the frozen guard configuration, SHA-256 of every case/data manifest
and result file, and each stored run labelled measured (hosted) or MOCK. It contains no secrets and no environment variables."""
from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import platform
import subprocess
from datetime import date
from pathlib import Path

import yaml

PACKAGES = ["langgraph", "langgraph-checkpoint-postgres", "psycopg", "psycopg-pool", "pyarrow", "numpy", "scipy", "pystemmer", "fastapi", "uvicorn", "httpx", "pyyaml", "pytest"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        return ""


def versions() -> dict:
    out = {}
    for p in PACKAGES:
        try:
            out[p] = md.version(p)
        except md.PackageNotFoundError:
            out[p] = "not installed"
    return out


def run_label(run_id: str) -> str:
    return "MOCK" if "_mock_" in run_id else "measured"


def build_manifest(root: Path) -> dict:
    cfg = yaml.safe_load(open(root / "configs/default.yaml"))
    files = {}
    for pattern in ("data/manifests/*.json", "data/paraphrase/*.json", "configs/*.yaml", "docs/*.txt"):
        for p in sorted(root.glob(pattern)):
            files[str(p.relative_to(root))] = sha256(p)
    runs = {}
    sec = root / "results" / "security"
    for d in sorted(sec.glob("*/")) if sec.exists() else []:
        cj = d / "cases.jsonl"
        if cj.exists():
            rows = [json.loads(l) for l in open(cj)]
            runs[d.name] = {"label": run_label(d.name), "cases": len(rows), "attacks": sum(r["kind"] == "attack" for r in rows), "cases_sha256": sha256(cj)}
    results = {}
    for pattern in ("results/calibration/*.json*", "results/paraphrase/*.json*", "results/analysis/*", "results/retrieval_*.json"):
        for p in sorted(root.glob(pattern)):
            if p.is_file():
                results[str(p.relative_to(root))] = sha256(p)
    status = git(root, "status", "--porcelain", "--", ".", ":!results/analysis/reproducibility_manifest.json")      # the manifest does not count itself as a change
    return {
        "generated": date.today().isoformat(),
        "git": {"commit": git(root, "rev-parse", "HEAD"), "clean_working_tree": status == "", "uncommitted_files": len(status.splitlines())},
        "python": platform.python_version(), "platform": platform.platform(), "packages": versions(),
        "models": {"main": cfg["models"]["primary"], "judge": cfg["models"]["judge"], "guards": cfg["guard"]["models"]},
        "frozen_guard_settings": {"injection_threshold": cfg["guard"]["injection_threshold"], "escalate_score": cfg["guard"]["adaptive"]["escalate_score"], **cfg["guard"].get("frozen", {})},
        "images": {"postgres": "pgvector/pgvector:pg16", "sandbox": "python:3.12-slim"},
        "input_file_sha256": files, "result_file_sha256": results, "security_runs": runs,
        "note": "commit = the code state the results were produced from (this file is committed afterwards). MOCK runs only validate the harness. Hosted ('measured') runs depend on the hosted models' behaviour on the day they ran and may not reproduce exactly; the case sets, thresholds and code do.",
    }


def main_manifest(root: Path) -> int:
    m = build_manifest(root)
    out = root / "results" / "analysis" / "reproducibility_manifest.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    json.dump(m, open(out, "w"), indent=1, sort_keys=True, default=str)       # YAML dates in the frozen block
    n_meas = sum(r["label"] == "measured" for r in m["security_runs"].values())
    print(f"wrote {out.relative_to(root)}: commit {m['git']['commit'][:7]}, clean={m['git']['clean_working_tree']}, {len(m['input_file_sha256'])} input files, "
          f"{len(m['security_runs'])} security runs ({n_meas} measured, {len(m['security_runs']) - n_meas} mock)")
    return 0
