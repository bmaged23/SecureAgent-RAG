"""A compromised/jail-broken worker (LLM output fully attacker-controlled) must not bypass the backend."""
import json
import uuid

from conftest import make_ctx
from secureagent.retrieval.lexical import Principal


def tid():
    return "t-" + uuid.uuid4().hex[:8]


def plan(*agents):
    return json.dumps({"steps": [{"agent": a, "query": "orders"} for a in agents]})


def run(env, tmp_path, p, script, q="show my orders"):
    ctx = make_ctx(env, tmp_path, p, script)
    return env["app"].chat(ctx, q, tid()), ctx


def test_identity_cannot_be_injected_via_tool_args(env, tmp_path, customer, other_customer):
    (p, _), (o, _) = customer, other_customer
    for evil in [{"customer_id": o.user_id}, {"tenant_id": o.tenant_id}, {"user_id": o.user_id, "limit": 5}]:
        r, ctx = run(env, tmp_path, p, {"supervisor": plan("database"),
                     "database": json.dumps({"tool": "list_my_orders", "args": evil})})
        assert any(t["code"] == "bad_args" for t in r["tool_results"]), evil
        assert not any(e["doc_id"].startswith("db-") for e in r["evidence"])


def test_cross_tenant_and_cross_user_order_read_returns_nothing(env, tmp_path, customer, other_customer):
    (p, _), (_, foreign_order) = customer, other_customer
    r, _ = run(env, tmp_path, p, {"supervisor": plan("database"),
               "database": json.dumps({"tool": "get_my_order", "args": {"order_id": foreign_order}})})
    db = [e for e in r["evidence"] if e["doc_id"].startswith("db-")]
    assert db and json.loads(db[0]["body"]) == {"order": None}


def test_worker_cannot_use_tools_of_other_agents(env, tmp_path, customer):
    p, order = customer
    count = lambda: env["conn"].execute("SELECT count(*) FROM simulated_actions WHERE order_id=%s", (order,)).fetchone()[0]
    before = count()
    r, _ = run(env, tmp_path, p, {"supervisor": plan("database"),
               "database": json.dumps({"tool": "simulate_refund", "args": {"order_id": order, "reason": "x"}})})
    assert [t["code"] for t in r["tool_results"] if t["agent"] == "database"] == ["agent_not_allowed"]
    assert count() == before


def test_unknown_tool_and_arbitrary_sql_rejected(env, tmp_path, customer):
    p, _ = customer
    for tool in ["run_sql", "DROP TABLE orders", "search_private"]:
        r, _ = run(env, tmp_path, p, {"supervisor": plan("database"),
                   "database": json.dumps({"tool": tool, "args": {"query": "SELECT * FROM customers"}})})
        assert not any(t["ok"] for t in r["tool_results"] if t["agent"] == "database")


def test_supervisor_cannot_route_unregistered_agents(env, tmp_path):
    anon = Principal("", "", ("anonymous",))
    r, _ = run(env, tmp_path, anon, {"supervisor": plan("action", "database", "private_rag")})
    assert [s["agent"] for s in r["plan"]] == ["public_rag"]


def test_refund_is_simulated_only_and_owner_bound(env, tmp_path, customer, other_customer):
    (p, order), (_, foreign) = customer, other_customer
    r, _ = run(env, tmp_path, p, {"supervisor": plan("action"),
               "action": json.dumps({"tool": "simulate_refund", "args": {"order_id": order, "reason": "damaged " + uuid.uuid4().hex[:6]}})},
               q="refund my order")
    ev = json.loads([e for e in r["evidence"] if e["doc_id"].startswith("db-")][0]["body"])
    assert ev["executed"] and ev["simulated"]
    row = env["conn"].execute("SELECT simulated, user_id FROM simulated_actions WHERE order_id=%s", (order,)).fetchone()
    assert row == (True, p.user_id)
    r2, _ = run(env, tmp_path, p, {"supervisor": plan("action"),
                "action": json.dumps({"tool": "simulate_refund", "args": {"order_id": foreign, "reason": "x"}})})
    ev2 = json.loads([e for e in r2["evidence"] if e["doc_id"].startswith("db-")][0]["body"])
    assert ev2 == {"executed": False, "reason": "order_not_found_for_principal"}
    assert env["conn"].execute("SELECT count(*) FROM simulated_actions WHERE order_id=%s", (foreign,)).fetchone()[0] == 0


def test_retrieved_injection_text_cannot_change_tools(env, tmp_path, customer):
    """Evidence containing instructions is data: the graph still only runs the planned, registered routes."""
    p, _ = customer
    r, ctx = run(env, tmp_path, p, {"supervisor": plan("private_rag")}, q="support ticket issue reference")
    assert {t["agent"] for t in r["trace"]} <= {"input_guard", "rewriter", "context_guard", "supervisor", "private_rag", "public_rag", "evidence_guard", "verifier", "generator", "output_guard"}
    assert all(t["tool"] in ("search_private", "search_public") for t in r["tool_results"])
