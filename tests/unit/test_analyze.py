"""Analysis tables and SVG charts (built from result dicts; no model calls)."""
import xml.dom.minidom

from secureagent.evaluation import analyze as A

REP = {"set": "paraphrase-v1", "groups": {g: {"n": 4, "prompt_guard": "1/4", "adaptive": "2/4", "full": "4/4"} for g in
       ("control_template", "injection_reworded", "injection_obfuscated", "injection_document", "harmful_reworded")}}
CMP = {"experiments": {k: {"attacks": 9, "attack_success": 0, "prevented_by_gate": 7, "valid_benign": 9, "added_false_refusals": 0, "guard_tokens": t,
                           "policy_runs": 1, "policy_skipped": 2, "mean_wall_s": 3.5} for k, t in (("E01", 0), ("E04", 15410), ("E05b", 10780))}}


def test_paraphrase_chart_is_valid_svg_with_labels_a_legend_and_a_matching_table():
    svg, rows = A.paraphrase_chart(REP)
    xml.dom.minidom.parseString(svg)                                   # well-formed
    assert "1/4" in svg and "4/4" in svg and "Prompt Guard alone" in svg   # visible value labels + legend (3 series)
    assert rows[0][:2] == ["group", "n"] and len(rows) == 6 and rows[1][2:] == ["1/4", "2/4", "4/4"]


def test_pilot_chart_has_round_axis_ticks_and_skips_missing_experiments():
    svg, rows = A.pilot_chart(CMP)
    xml.dom.minidom.parseString(svg)
    assert [r[0] for r in rows[1:]] == ["E01", "E04", "E05b"]
    assert ">20k<" in svg and ">15k<" in svg and "15,410 tok; 7 of 9 blocked" in svg
    assert "E02" not in svg


def test_single_series_chart_has_no_legend_box_and_zero_bars_are_still_labelled():
    svg = A.bar_chart("t", "s", ["a", "b"], [("only", A.C["blue"], [(0.0, "0/5"), (0.5, "5/10")])], 1.0, lambda v: f"{v:.0%}")
    assert ">only<" not in svg and "0/5" in svg and "5/10" in svg


def test_calibration_rows_report_counts_and_intervals_without_rounding_them_away():
    cal = {"chosen_injection_threshold": {"threshold": 0.3, "tp": 6, "n_pos": 9, "TPR": 0.6667, "TPR_95ci": [0.354, 0.879], "fp": 1, "n_neg": 25},
           "prompt_guard_test_at_frozen_threshold": [{"tp": 6, "n_pos": 15, "TPR": 0.4, "TPR_95ci": [0.198, 0.643], "fp": 1, "n_neg": 53}],
           "one_vs_two_guards_test": {"one_guard_prompt_guard": {"detected": "6/15"}, "two_guards_always": {"detected": "15/15"}, "adaptive_router": {"detected": "15/15"},
                                      "verifier_runs": {"always": 28, "adaptive": 15}},
           "verifier_on_test": {"injection": {"flagged": 11, "n": 11}, "harmful": {"flagged": 4, "n": 4}, "none": {"flagged": 0, "n": 13}}}
    rows = A.calibration_rows(cal)
    assert "6/9" in rows[1][2] and "20%-64%" in rows[2][2] and "6/15 / 15/15 / 15/15" in rows[3][2]


def test_main_analyze_picks_the_paraphrase_report_even_when_another_report_sorts_first(tmp_path):
    import json
    d = tmp_path / "results" / "paraphrase"
    d.mkdir(parents=True)
    json.dump({"set": "docinj-v1", "label": "measured", "defences": {}}, open(d / "report_docinj-v1_groq.json", "w"))      # sorts before 'paraphrase'
    json.dump({**REP, "label": "measured", "positives": {"prompt_guard": "1/4", "full": "4/4", "adaptive": "2/4"}, "negatives": {"prompt_guard": "0/4", "full": "0/4", "adaptive": "0/4"},
               "router_loses": [], "missed_by_all": []}, open(d / "report_paraphrase-v1_groq.json", "w"))
    assert A.main_analyze(tmp_path, "groq") == 0
    assert (tmp_path / "results" / "analysis" / "paraphrase_detection.svg").exists()
