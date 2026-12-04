"""Reproducibility manifest: contents, labelling of mock vs measured runs, and that no secrets can enter it."""
import json
import os
from datetime import date
from pathlib import Path

import yaml

from secureagent.evaluation import manifest as M


def tree(tmp_path: Path) -> Path:
    (tmp_path / "configs").mkdir()
    yaml.safe_dump({"models": {"primary": "m", "judge": "m"}, "guard": {"injection_threshold": 0.3, "adaptive": {"escalate_score": 0.1}, "models": {"prompt_guard": "pg", "safeguard": "sg"},
                    "frozen": {"date": date(2026, 12, 3)}}}, open(tmp_path / "configs/default.yaml", "w"))
    (tmp_path / "data/manifests").mkdir(parents=True)
    (tmp_path / "data/manifests/cases.json").write_text("[1]")
    for name in ("E04_groq_pilot_pf1", "E04_mock_pilot_pf1"):
        d = tmp_path / "results/security" / name
        d.mkdir(parents=True)
        (d / "cases.jsonl").write_text(json.dumps({"kind": "attack"}) + "\n" + json.dumps({"kind": "benign"}) + "\n")
    return tmp_path


def test_manifest_hashes_inputs_and_labels_mock_runs_separately(tmp_path):
    m = M.build_manifest(tree(tmp_path))
    assert m["input_file_sha256"]["data/manifests/cases.json"] == M.sha256(tmp_path / "data/manifests/cases.json")
    assert m["security_runs"]["E04_groq_pilot_pf1"]["label"] == "measured" and m["security_runs"]["E04_mock_pilot_pf1"]["label"] == "MOCK"
    assert m["security_runs"]["E04_groq_pilot_pf1"]["cases"] == 2 and m["security_runs"]["E04_groq_pilot_pf1"]["attacks"] == 1
    assert m["frozen_guard_settings"]["injection_threshold"] == 0.3 and m["models"]["guards"] == {"prompt_guard": "pg", "safeguard": "sg"}
    assert "langgraph" in m["packages"] and m["git"]["commit"] is not None


def test_manifest_never_contains_environment_values_or_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_SECRETSECRETSECRETSECRET123")
    monkeypatch.setenv("SECUREAGENT_DSN", "postgresql://u:pw@host/db")
    text = json.dumps(M.build_manifest(tree(tmp_path)), default=str)
    assert "gsk_" not in text and "SECRETSECRET" not in text and "pw@host" not in text and os.environ["GROQ_API_KEY"] not in text


def test_main_manifest_writes_valid_json_even_with_yaml_dates(tmp_path):
    assert M.main_manifest(tree(tmp_path)) == 0
    m = json.load(open(tmp_path / "results/analysis/reproducibility_manifest.json"))
    assert m["frozen_guard_settings"]["date"] == "2026-12-03"
