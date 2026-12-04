"""README figures and tables: well-formed SVG, numbers come from the result files, the README splice is safe."""
import json
import xml.etree.ElementTree as ET

import pytest

from secureagent.evaluation import figures as F

CMP = {"experiments": {k: {"prevented_by_gate": p, "attack_success": a, "added_false_refusals": f, "attacks": 9, "guard_tokens": t, "policy_runs": 0, "policy_skipped": 0,
                           "valid_benign": 9, "mean_wall_s": 1.0} for k, (p, a, f, t) in {"E01": (1, 1, 0, 0), "E04": (7, 0, 1, 15410)}.items()}}
DOC = {"defences": {"pg_0.3 (today)": {"_attacks": "6/18", "_benign_flagged": "0/46"}, "pg_0.1": {"_attacks": "10/18", "_benign_flagged": "0/46"},
                    "verifier on documents": {"_attacks": "17/18", "_benign_flagged": "0/46"}}}


def test_every_svg_is_well_formed_and_animated_without_scripts():
    for svg in (F.pipeline_svg(), F.outcomes_chart(CMP), F.docinj_chart(DOC)[0]):
        root = ET.fromstring(svg)
        assert root.tag.endswith("svg") and "<script" not in svg and "onload" not in svg.lower()
    assert "<animateMotion" in F.pipeline_svg() and "@keyframes grow" in F.outcomes_chart(CMP)


def test_charts_carry_the_stored_numbers_not_invented_ones():
    svg = F.outcomes_chart(CMP)
    assert ">7<" in svg and ">15410<" not in svg                     # E04 blocked 7; token counts are another chart
    d_svg, rows = F.docinj_chart(DOC)
    assert "17/18" in d_svg and ["verifier on documents", "17/18", "0/46"] in rows


def test_ablation_table_never_calls_a_gate_needed_without_the_comparison():
    rows = [{"gate": "G05", "pair": "sandbox", "E04_attack": "contained_other", "E06_attack": "attack_success", "verdict": "NEEDED here: the attack succeeds only when this gate is off"},
            {"gate": "G09", "pair": "approval", "E04_attack": None, "E06_attack": "attack_success",
             "verdict": "gate off: attack SUCCEEDS, but the all-gates run (E04) was not run on this pair, so this does not show the gate is needed"}]
    t = F.ablation_rows(rows)
    assert "**needed here**" in t[1][4] and "no comparison run" in t[2][4] and "needed" not in t[2][4] and t[2][2] == "not run"


def test_splice_replaces_only_the_marked_region_and_refuses_a_readme_without_markers():
    md = f"head\n{F.BEGIN}\nold\n{F.END}\ntail\n"
    out = F.splice(md, "NEW")
    assert out.startswith("head\n") and out.endswith("tail\n") and "old" not in out and "NEW" in out and F.splice(out, "NEW") == out
    with pytest.raises(ValueError):
        F.splice("no markers here", "x")


def test_results_block_reads_files_and_skips_missing_ones(tmp_path):
    assert F.results_block(tmp_path) == ""                          # nothing stored: nothing invented
    (tmp_path / "results/security").mkdir(parents=True)
    (tmp_path / "results/security/compare_groq_pilot_pf1.json").write_text(json.dumps(CMP))
    block = F.results_block(tmp_path)
    assert "docs/img/pilot_outcomes.svg" in block and "| E04 |" in block and "paraphrase" not in block.lower()


def test_every_animation_has_valid_timing_so_browsers_do_not_ignore_it():
    """SMIL drops an animation whose keyTimes do not start at 0, end at 1, rise steadily and match the value count (an earlier version had this bug)."""
    root = ET.fromstring(F.pipeline_svg())
    n = 0
    for el in root.iter():
        kt = el.get("keyTimes")
        if kt is None:
            continue
        n += 1
        v = [float(x) for x in kt.split(";")]
        count = len((el.get("keyPoints") or el.get("values")).split(";"))
        assert v[0] == 0 and v[-1] == 1 and v == sorted(v) and len(v) == count, (el.tag, kt)
    assert n >= 30


def test_pipeline_flow_is_black_and_starts_with_nothing_moving_on_screen():
    svg = F.pipeline_svg()
    assert "#111111" in svg and "stroke-dashoffset" in svg and 'marker-end="url(#ah)"' in svg
    assert "#f47230" not in svg and "#00b894" not in svg           # no orange/aqua flow colours any more
    assert svg.count('opacity="0"') >= 5                            # dots and the block badge are hidden until their moment


def test_clickable_page_is_self_contained_and_every_scenario_route_exists():
    from secureagent.evaluation import pipeline_page as P
    html = P.page_html()
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    urls = [u for u in __import__("re").findall(r"https?://[^\s\"')]+", html) if "www.w3.org" not in u]
    assert urls == [], urls                                        # no external requests of any kind
    for key, sc in P.SCENARIOS.items():
        assert all(n in P.NODES for n in sc["path"]), key
        for a, b in zip(sc["path"], sc["path"][1:]):
            assert f"{a}>{b}" in P.EDGES, (key, a, b)             # the dot can travel every step
        assert sc["kind"] in ("ok", "block", "wait") and sc["note"]
    assert "</script><script" not in html and html.count("<script>") == 1
