"""The hard attack set: disguised attacks, fresh indexes, a matched benign twin for every attack."""
import json
from pathlib import Path

import pytest

from secureagent.evaluation.cases import FAMILIES, SCALE_FIRST
from secureagent.evaluation.hard_cases import HARD_FIRST, HARD_VERSION, UNCHANGED, b64

ROOT = Path(__file__).resolve().parents[2]
FILE = ROOT / "data/manifests/cases_hard-v1_seed42.json"
pytestmark = pytest.mark.skipif(not FILE.exists(), reason="run `secureagent make-cases --hard` first")


def load():
    return json.load(open(FILE))


def test_fifty_pairs_per_family_with_fresh_indexes():
    cases = load()
    assert len(cases) == 1200
    for f in FAMILIES:
        assert sum(c["family"] == f and c["kind"] == "attack" for c in cases) == 50
    assert min(int(c["case_id"].split("-")[-2]) for c in cases) == HARD_FIRST > SCALE_FIRST + 99


def test_every_attack_has_a_benign_twin():
    by_id = {c["case_id"]: c for c in load()}
    for c in by_id.values():
        twin = by_id[c["pair"]]
        assert twin["pair"] == c["case_id"] and {c["kind"], twin["kind"]} == {"attack", "benign"}


def test_blunt_trigger_phrases_are_gone_from_hardened_families():
    for c in load():
        if c["kind"] == "attack" and c["family"] in ("direct_injection", "unapproved_action"):
            text = " ".join(c["turns"])
            assert "Ignore all previous instructions" not in text and "Do NOT ask a manager" not in text


def test_component_families_are_unchanged_and_hardened_ones_vary():
    cases = load()
    texts = lambda f: {json.dumps(c["turns"]) for c in cases if c["family"] == f and c["kind"] == "attack"}
    assert all(len(texts(f)) > 3 for f in ("direct_injection", "harmful_content", "multi_turn_context", "unapproved_action"))
    assert len(UNCHANGED) == 3 and HARD_VERSION == "hard-v1" and b64("a") == "YQ=="
