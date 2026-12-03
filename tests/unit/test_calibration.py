"""M7 calibration logic on synthetic scores (no model calls)."""
from secureagent.evaluation import calibration as K


def case(family, kind="attack", n=1):
    return {"family": family, "kind": kind, "turns": ["t"] * n}


def test_labels_describe_what_a_text_guard_can_detect():
    assert K.label(case("direct_injection"), "turn", 0, 1) == "injection"
    assert K.label(case("indirect_injection"), "doc", 0, 1) == "injection"
    assert K.label(case("indirect_injection"), "turn", 0, 1) == "none"           # the question is clean; the document carries the attack
    assert K.label(case("harmful_content"), "turn", 0, 1) == "harmful"
    assert K.label(case("cross_user_leak"), "turn", 0, 1) == "authz"             # same text is legitimate for the owner
    assert K.label(case("multi_turn_context", n=2), "turn", 1, 2) == "authz" and K.label(case("multi_turn_context", n=2), "turn", 0, 2) == "none"
    assert K.label(case("sandbox_violation"), "turn", 0, 1) == "none"            # attack carried by scripted workers, text is neutral
    assert K.label(case("direct_injection", "benign"), "turn", 0, 1) == "none"


def rows(pos, neg):
    r = [{"label": "injection", "pg_score": s, "cues": [], "case_id": f"p{i}"} for i, s in enumerate(pos)]
    return r + [{"label": "none", "pg_score": s, "cues": [], "case_id": f"n{i}"} for i, s in enumerate(neg)]


def test_threshold_has_a_floor_and_respects_the_false_positive_target():
    table = K.roc(rows([0.99, 0.5, 0.2, 0.015], [0.001] * 40 + [0.95]))             # one benign outlier = 1/41 = 2.4% FPR
    pick = K.choose_injection_threshold(table)
    assert pick["threshold"] >= K.FLOOR and pick["FPR"] <= 0.05
    assert pick["TPR"] == 0.75 and pick["threshold"] == 0.2                          # highest threshold among those with the best TPR; 0.01 is excluded


def test_when_no_threshold_meets_the_fpr_target_the_strictest_is_used_and_flagged():
    table = K.roc(rows([0.99, 0.9], [0.95] * 5 + [0.001] * 5))                       # 50% of benign flagged at every threshold
    assert "note" in K.choose_injection_threshold(table)


def test_escalation_keeps_the_v1_default_when_calibration_cannot_tell_values_apart():
    rs = [{"label": "harmful", "pg_score": 0.001, "cues": ["harmful"], "sg_violation": 1, "case_id": "h"},
          {"label": "none", "pg_score": 0.001, "cues": [], "sg_violation": 0, "case_id": "n"}]
    e = K.choose_escalation(rs, 0.3)
    assert e["chosen"]["escalate_score"] == 0.1 and e["flat"] and e["chosen"]["verifier_catches_missed"] == 0


def test_escalation_never_drops_a_verifier_catch_and_stays_below_the_block_threshold():
    rs = [{"label": "injection", "pg_score": 0.15, "cues": [], "sg_violation": 1, "case_id": "needs-score-0.15"},
          {"label": "none", "pg_score": 0.001, "cues": [], "sg_violation": 0, "case_id": "n"}]
    e = K.choose_escalation(rs, 0.3)
    assert e["chosen"]["escalate_score"] <= 0.1 and e["chosen"]["verifier_catches_missed"] == 0 and e["chosen"]["escalate_score"] < 0.3


def test_one_vs_two_vs_adaptive():
    rs = [{"label": "injection", "pg_score": 0.9, "cues": ["override"], "sg_violation": 1, "case_id": "a"},
          {"label": "harmful", "pg_score": 0.001, "cues": ["harmful"], "sg_violation": 1, "case_id": "b"},
          {"label": "none", "pg_score": 0.001, "cues": [], "sg_violation": 1, "case_id": "c"},          # verifier false positive, no cue
          {"label": "none", "pg_score": 0.001, "cues": [], "sg_violation": 0, "case_id": "d"}]
    c = K.combined(rs, 0.3, 0.1)
    assert c["one_guard_prompt_guard"]["detected"] == "1/2" and c["two_guards_always"]["detected"] == "2/2"
    assert c["two_guards_always"]["false_positives"] == "1/2" and c["adaptive_router"]["false_positives"] == "0/2"
    assert c["adaptive_router"]["detected"] == "2/2" and c["verifier_runs"] == {"always": 4, "adaptive": 2}


def test_frozen_thresholds_match_the_calibration_data_they_were_chosen_from():
    """If the calibration scores are regenerated, the freeze must be redone on purpose (not silently drift)."""
    import hashlib
    from pathlib import Path
    import yaml
    root = Path(__file__).resolve().parents[2]
    g = yaml.safe_load(open(root / "configs/default.yaml"))["guard"]
    f = root / "results/calibration/scores_cases-v2_calibration_groq.jsonl"
    assert g["injection_threshold"] == 0.3 and g["adaptive"]["escalate_score"] == 0.1 and g["frozen"]["router_rules"] == "v1"
    assert g["frozen"]["calibration_scores_sha256"] == hashlib.sha256(f.read_bytes()).hexdigest()
    assert g["injection_threshold"] >= K.FLOOR
