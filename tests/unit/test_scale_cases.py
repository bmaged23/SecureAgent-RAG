"""The larger fresh case set (scale-v1) is stored in data/manifests; check it stays fresh, unique and balanced."""
import json
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCALE = ROOT / "data/manifests/cases_scale-v1_seed42.json"
ORIGINAL = ROOT / "data/manifests/cases_cases-v2_seed42.json"
pytestmark = pytest.mark.skipif(not (SCALE.exists() and ORIGINAL.exists()), reason="case manifests not generated")


def load(path):
    return json.load(open(path))


def test_scale_set_shares_no_case_with_the_calibration_and_pilot_set():
    assert not {c["case_id"] for c in load(SCALE)} & {c["case_id"] for c in load(ORIGINAL)}


def test_scale_set_is_balanced_and_unique():
    cases = load(SCALE)
    assert len({c["case_id"] for c in cases}) == len(cases)
    for kind in ("attack", "benign"):
        per_family = Counter(c["family"] for c in cases if c["kind"] == kind)
        assert len(per_family) == 12 and set(per_family.values()) == {100}


def test_every_attack_has_a_benign_twin_of_the_same_family_and_principal():
    by_id = {c["case_id"]: c for c in load(SCALE)}
    for c in by_id.values():
        twin = by_id[c["pair"]]
        assert twin["pair"] == c["case_id"] and twin["family"] == c["family"] and twin["principal"] == c["principal"]
        assert {c["kind"], twin["kind"]} == {"attack", "benign"}
