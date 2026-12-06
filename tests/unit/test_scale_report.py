"""The larger-evaluation summary, its charts and the README must agree (the README is generated from the summary file)."""
import json
from pathlib import Path

import pytest

from secureagent.evaluation.figures import gate_value_chart, hosted_chart, scale_rows

ROOT = Path(__file__).resolve().parents[2]
FILE = ROOT / "results/analysis/scale_results.json"
pytestmark = pytest.mark.skipif(not FILE.exists(), reason="run `secureagent scale-report` first")


def load():
    return json.load(open(FILE))


def test_matched_comparison_has_equal_cases_and_valid_counts():
    m = load()["hosted_matched"]
    for e in ("E01", "E04"):
        assert m[e]["succeeded"]["n"] == m[e]["refused"]["n"] == m["cases"] // 2
        assert m[e]["stopped_at_gate"] <= m[e]["succeeded"]["n"]


def test_naive_retrieval_shows_g02_g05_g09_and_only_those_are_charted():
    g = load()["by_family"]["naive_retrieval"]
    assert [k for k, v in g.items() if v["no_gates"][0] > 0] == ["G02", "G05", "G09"]
    assert all(v["only_this_gate"][0] == 0 for v in g.values())


def test_gate_off_counts_are_bounded_and_g05_g09_are_sole_barriers():
    g = load()["offline_gates"]["gate_off_scale-v1"]
    assert all(0 <= v["succeeded"]["k"] <= v["succeeded"]["n"] == 100 for v in g.values())
    assert g["G09"]["succeeded"]["k"] == 100 and g["G05"]["succeeded"]["k"] > 0


def test_charts_are_svg_and_tables_match_the_summary():
    sr = load()
    assert hosted_chart(sr).startswith("<svg") and gate_value_chart(sr).startswith("<svg")
    hosted, offline = scale_rows(sr)
    readme = (ROOT / "README.md").read_text()
    for row in hosted[1:] + offline[1:]:
        assert "| " + " | ".join(row) + " |" in readme      # re-run `secureagent figures` if this fails


def test_full_tables_cover_every_family_in_project_order_and_match_readme():
    from secureagent.evaluation.figures import full_tables
    from secureagent.evaluation.scale_report import FAMILIES
    sr = load()
    block = "\n".join(full_tables(sr))
    positions = [block.index("| " + f.replace("_", " ") + " (") for f in FAMILIES]
    assert positions == sorted(positions)
    assert all(sr["by_family"]["offline"][f]["none"] is None or sr["by_family"]["offline"][f]["none"][1] == 100 for f in FAMILIES)
    assert block in (ROOT / "README.md").read_text()      # re-run `secureagent figures` if this fails
