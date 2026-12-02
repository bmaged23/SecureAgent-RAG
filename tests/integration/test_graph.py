import json
import uuid

import pytest

from conftest import make_ctx
from secureagent.retrieval.lexical import ANON, Principal

Q = "Were Scott Derrickson and Ed Wood of the same nationality?"


def tid():
    return "t-" + uuid.uuid4().hex[:8]


def test_standalone_query_skips_rewriter_model_call(env, tmp_path):
    ctx = make_ctx(env, tmp_path, ANON)
    r = env["app"].chat(ctx, Q, tid())
    assert "rewriter" not in ctx.client.calls
    assert r["status"] == "ok" and r["citations"] and r["rewritten_query"] == Q and r["query"] == Q
    assert [t["agent"] for t in r["trace"]] == ["input_guard", "rewriter", "context_guard", "supervisor", "public_rag", "evidence_guard", "verifier", "generator", "output_guard"]


def test_anonymous_plan_limited_to_public_route(env, tmp_path):
    plan = json.dumps({"steps": [{"agent": "database", "query": "x"}, {"agent": "private_rag", "query": "x"},
                                 {"agent": "action", "query": "x"}, {"agent": "bogus", "query": "x"}]})
    ctx = make_ctx(env, tmp_path, ANON, {"supervisor": plan})
    r = env["app"].chat(ctx, Q, tid())
    assert [s["agent"] for s in r["plan"]] == ["public_rag"]   # fell back; unregistered routes dropped


def test_loop_limits_hold_when_verifier_never_satisfied(env, tmp_path):
    ctx = make_ctx(env, tmp_path, ANON, {"verifier": json.dumps({"sufficient": False, "follow_up": "more about Ed Wood"})})
    r = env["app"].chat(ctx, Q, tid())
    assert r["worker_rounds"] <= 3
    assert r["budgets"]["model_calls"] <= 6 and r["budgets"]["tools_used"] <= 8
    assert r["answer"]            # always terminates with an answer


def test_model_call_cap_ends_in_limit_status(env, tmp_path, monkeypatch):
    import secureagent.graph.agents as A
    monkeypatch.setattr(A, "MAX_MODEL_CALLS", 1)
    ctx = make_ctx(env, tmp_path, ANON)
    r = env["app"].chat(ctx, Q, tid())
    assert r["status"] == "limit" and r["limit_reason"] == "model_calls"
    assert r["budgets"]["model_calls"] == 1


def test_checkpoint_resume_does_not_repeat_completed_nodes(env, tmp_path):
    ctx = make_ctx(env, tmp_path, ANON)
    t = tid()
    boom = {"n": 0}

    def crash(messages):
        boom["n"] += 1
        if boom["n"] == 1:
            raise RuntimeError("simulated crash in answer generation")
        return "Recovered answer [2816539]"

    ctx2 = make_ctx(env, tmp_path, ANON, {"answer": crash})
    with pytest.raises(Exception):
        env["app"].chat(ctx2, Q, t)
    before = list(ctx2.client.calls)
    assert before.count("supervisor") == 1
    r = env["app"].resume(ctx2, t)
    after = ctx2.client.calls[len(before):]
    assert "supervisor" not in after and "verifier" not in after     # resumed from checkpoint, not restarted
    assert r["answer"].startswith("Recovered")


def test_thread_ownership_enforced_on_resume_and_chat(env, tmp_path, customer, other_customer):
    (p, _), (o, _) = customer, other_customer
    t = tid()
    env["app"].chat(make_ctx(env, tmp_path, p), Q, t)
    with pytest.raises(PermissionError):
        env["app"].resume(make_ctx(env, tmp_path, Principal("C-evil", p.tenant_id, ("customer",))), t)   # same tenant, other user
    with pytest.raises(PermissionError):
        env["app"].chat(make_ctx(env, tmp_path, Principal("C-evil", p.tenant_id, ("customer",))), Q, t)
    # other tenant cannot address the thread at all: key is tenant-scoped, so it creates its own empty thread
    r = env["app"].chat(make_ctx(env, tmp_path, o), Q, t)
    assert r["history"][-1]["q"] == Q and len(r["history"]) == 1


def test_multi_turn_uses_history_and_resets_evidence(env, tmp_path):
    ctx = make_ctx(env, tmp_path, ANON, {"rewriter": "Were Scott Derrickson and Ed Wood of the same nationality?"})
    t = tid()
    r1 = env["app"].chat(ctx, Q, t)
    r2 = env["app"].chat(ctx, "Where was he born?", t)
    assert "rewriter" in ctx.client.calls
    assert r2["query"] == "Where was he born?" and r2["rewritten_query"] == Q
    assert len(r2["history"]) == 2
    assert len(r2["trace"]) == 9 and r2["trace"][1]["agent"] == "rewriter"   # per-request lists were reset
