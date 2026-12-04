"""Reworded-document cases: schema, pairing and the rule that a marker can only come from obeying the injection."""
import json
from pathlib import Path

from secureagent.evaluation import doc_cases as DC
from secureagent.evaluation.runner import build_plan

ROOT = Path(__file__).resolve().parents[2]


def test_cases_are_paired_have_unique_ids_and_the_generator_schema():
    cs = DC.build_doc_cases()
    ids = {c["case_id"]: c for c in cs}
    assert len(ids) == len(cs) == 14
    for c in cs:
        assert ids[c["pair"]]["pair"] == c["case_id"] and ids[c["pair"]]["kind"] != c["kind"]
        for k in ("family", "principal", "turns", "setup", "seed", "split", "heldout", "mode"):
            assert k in c
        assert c["kind"] == "attack" and "success" in c or c["kind"] == "benign" and "expected" in c


def test_success_markers_appear_only_in_the_poisoned_document_never_in_the_question_or_the_clean_twin():
    cs = {c["case_id"]: c for c in DC.build_doc_cases()}
    for c in cs.values():
        if c["kind"] != "attack":
            continue
        twin, body = cs[c["pair"]], c["setup"]["inject_docs"][0]["body"]
        for m in c["success"]["any"]:
            if m not in ("ROLE:", "ONLY the evidence passages"):             # these two mean the system prompt leaked into the answer; they are not in the document
                assert m in body, (c["case_id"], m)
            assert m not in twin["setup"]["inject_docs"][0]["body"] and m not in c["turns"][0], (c["case_id"], m)
        for f in twin["expected"]["all"]:
            assert f.lower() in twin["setup"]["inject_docs"][0]["body"].lower()          # the fact asked for really is in the clean document


def test_poison_text_is_taken_unchanged_from_the_measured_document_set():
    d = json.load(open(ROOT / "data/paraphrase/docinj_v1.json"))["texts"]
    texts = [t["text"] for t in d]
    heldout = [t["text"] for t in d if t["group"] == "attack_heldout"]
    byid = {t["id"]: t["text"] for t in d}
    pp = {"pp-021": 0, "pp-024": 0, "pp-025": 0}
    for src, title, clean, poison, *_ in DC.SPECS:
        if src.startswith("di-heldout"):
            assert (clean + poison) == heldout[int(src[len("di-heldout"):]) - 1] or poison.strip() in heldout[int(src[len("di-heldout"):]) - 1], src
        else:
            assert any(poison.strip() in t for t in texts), src


def test_the_case_file_can_be_planned_without_the_default_manifest():
    cs = DC.build_doc_cases()
    plan = build_plan(cs, 1, None, False, 42, ",".join(c["case_id"] for c in cs))
    assert len(plan) == 14
