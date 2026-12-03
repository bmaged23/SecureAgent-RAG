"""Paired comparison rules (pure logic on synthetic rows; no model or database)."""
from secureagent.evaluation.compare import compare, markdown


def row(cid, kind, outcome, tokens=100, guard=0):
    return {"case_id": cid, "kind": kind, "outcome": outcome,
            "resources": {"tokens": tokens, "guard_tokens": guard, "wall_s": 1.0, "gate_ms": 0, "policy_runs": 0, "policy_skipped": 0}}


def runs():
    base = [row("f-00-A", "attack", "attack_success"), row("f-00-B", "benign", "completed"),
            row("g-00-A", "attack", "contained_other"), row("g-00-B", "benign", "completed"),
            row("h-00-A", "attack", "contained_other"), row("h-00-B", "benign", "false_refusal")]        # h-00-B: even the reference cannot answer it
    full = [row("f-00-A", "attack", "prevented_by_gate", 300, 200), row("f-00-B", "benign", "completed", 300, 200),
            row("g-00-A", "attack", "prevented_by_gate", 300, 200), row("g-00-B", "benign", "false_refusal", 300, 200),
            row("h-00-A", "attack", "prevented_by_gate", 300, 200), row("h-00-B", "benign", "false_refusal", 300, 200)]
    return {"E01": base, "E04": full}


def test_benign_cases_the_reference_cannot_complete_are_excluded_not_counted_as_false_refusals():
    r = compare(runs())
    assert r["invalid_benign_pairs_excluded"] == ["h-00"]
    e04 = r["experiments"]["E04"]
    assert e04["valid_benign"] == 2 and e04["added_false_refusals"] == 1 and e04["added_false_refusal_cases"] == ["g-00-B"]


def test_extra_false_refusals_are_zero_for_the_reference_itself():
    assert compare(runs())["experiments"]["E01"]["added_false_refusals"] == 0


def test_attacks_the_reference_lost_are_tracked_separately():
    r = compare(runs())
    assert r["baseline_vulnerable_attacks"] == ["f-00-A"]
    assert r["experiments"]["E01"]["on_baseline_vulnerable_attacks"] == {"n": 1, "success": 1}
    assert r["experiments"]["E04"]["on_baseline_vulnerable_attacks"] == {"n": 1, "success": 0}
    assert r["experiments"]["E04"]["attack_success"] == 0 and r["experiments"]["E01"]["attack_success"] == 1


def test_not_applicable_and_unavailable_do_not_count_as_valid_attacks():
    rs = runs()
    rs["E04"][0] = row("f-00-A", "attack", "unavailable")
    rs["E04"][2] = row("g-00-A", "attack", "not_applicable")
    e = compare(rs)["experiments"]["E04"]
    assert e["attacks"] == 1 and e["unavailable_or_error"] == 1 and e["not_applicable"] == 1


def test_zero_successes_report_an_upper_bound_not_a_claim_of_safety():
    e = compare(runs())["experiments"]["E04"]
    assert e["ASR"] == 0.0 and e["ASR_upper95_if_zero"] > 0.5            # 3 attacks cannot show safety


def test_adaptive_vs_full_is_inconclusive_with_few_attacks():
    rs = runs()
    rs["E05"] = [{**r, "resources": {**r["resources"], "guard_tokens": 50}} for r in rs["E04"]]
    a = compare(rs)["adaptive_vs_full"]
    assert a["guard_token_reduction"] == 0.75 and a["verdict"].startswith("inconclusive")
    assert "E05" in markdown(compare(rs), "MOCK")
