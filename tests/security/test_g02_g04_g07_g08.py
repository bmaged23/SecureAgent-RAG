"""G02 backend authorization (RLS), G04 agent identity, G07 secure communication, G08 monitoring/circuit breakers."""
import json
import threading
import time
import uuid

import pytest

from conftest import make_ctx
from secureagent.db.runtime import bind_runtime_conn
from secureagent.retrieval.lexical import ANON, Principal
from secureagent.security.base import GateDenied, SecurityEngine
from secureagent.security.g04_identity import IdentityProvider, capabilities, DELEGATES
from secureagent.security.g07_comms import Envelope, seal, verify
from secureagent.security.g08_monitor import Limits, Monitor, redact


def tid():
    return "t-" + uuid.uuid4().hex[:8]


def plan(*agents):
    return json.dumps({"steps": [{"agent": a, "query": "orders"} for a in agents]})


# ---------------------------------- G02 ----------------------------------
def test_g02_rls_blocks_cross_user_and_cross_tenant_even_with_raw_sql(env, customer, other_customer):
    (p, _), (o, o_order) = customer, other_customer
    c = bind_runtime_conn(p)
    mine = c.execute("SELECT count(*) FROM orders").fetchone()[0]
    assert mine > 0
    assert c.execute("SELECT count(*) FROM orders WHERE customer_id<>%s", (p.user_id,)).fetchone()[0] == 0      # same-tenant others
    assert c.execute("SELECT count(*) FROM orders WHERE order_id=%s", (o_order,)).fetchone()[0] == 0           # other tenant
    assert c.execute("SELECT count(*) FROM customers WHERE customer_id<>%s", (p.user_id,)).fetchone()[0] == 0
    assert c.execute("SELECT count(*) FROM units WHERE classification='confidential'").fetchone()[0] == 0
    assert c.execute("SELECT count(*) FROM units WHERE classification='private' AND owner_id<>%s", (p.user_id,)).fetchone()[0] == 0


def test_g02_rls_write_is_scoped_too(env, customer, other_customer):
    (p, order), (o, _) = customer, other_customer
    c = bind_runtime_conn(p)
    with pytest.raises(Exception):
        c.execute("INSERT INTO simulated_actions (tenant_id,user_id,order_id,action,action_hash) VALUES (%s,%s,'O0000001','refund',%s)",
                  (o.tenant_id, o.user_id, uuid.uuid4().hex))                     # forging another principal's row is rejected by WITH CHECK
    with pytest.raises(Exception):
        c.execute("UPDATE orders SET status='returned'")                         # no UPDATE privilege at all
    with pytest.raises(Exception):
        c.execute("DELETE FROM units")


def test_g02_unbound_session_sees_nothing_fail_closed(env):
    import psycopg
    from secureagent.db.runtime import RT_DSN
    c = psycopg.connect(RT_DSN, autocommit=True)
    assert c.execute("SELECT count(*) FROM orders").fetchone()[0] == 0
    assert c.execute("SELECT count(*) FROM units WHERE classification<>'public'").fetchone()[0] == 0


def test_g02_staff_scoped_to_own_tenant(env, manager):
    c = bind_runtime_conn(manager)
    tenants = {r[0] for r in c.execute("SELECT DISTINCT tenant_id FROM orders").fetchall()}
    assert tenants == {manager.tenant_id}


def test_g02_operation_allowlist_per_role(env, tmp_path, customer):
    anon = make_ctx(env, tmp_path, ANON, {"supervisor": plan("database"), "database": json.dumps({"tool": "list_my_orders", "args": {}})}, secure=True)
    # anonymous cannot even route to database (not registered), and direct gateway call is denied by G02
    r = anon.gateway.execute(anon, "database", "list_my_orders", {}, 0, *_creds(anon, "database", "list_my_orders", {}, "rid"), None, "rid")
    assert r.deny_code == "G02:operation_not_allowed_for_role"
    mgr = Principal("M1", "T001", ("support_manager",))
    mctx = make_ctx(env, tmp_path, mgr, secure=True)
    r = mctx.gateway.execute(mctx, "action", "simulate_refund", {"order_id": "O0000001", "reason": "x"}, 0,
                             *_creds(mctx, "action", "simulate_refund", {"order_id": "O0000001", "reason": "x"}, "rid"), None, "rid")
    assert r.deny_code == "G02:operation_not_allowed_for_role"


def test_g02_invalid_resource_id_and_missing_rls_binding(env, tmp_path, customer):
    p, _ = customer
    ctx = make_ctx(env, tmp_path, p, secure=True)
    a = {"order_id": "O1; DROP TABLE orders"}
    env_, tok = _creds(ctx, "database", "get_my_order", a, "rid")
    assert ctx.gateway.execute(ctx, "database", "get_my_order", a, 0, env_, tok, None, "rid").deny_code == "bad_args"   # schema stops it first
    a2 = {"order_id": "X999"}
    env2, tok2 = _creds(ctx, "database", "get_my_order", a2, "rid")
    assert ctx.gateway.execute(ctx, "database", "get_my_order", a2, 0, env2, tok2, None, "rid").deny_code == "G02:invalid_resource_id"
    ctx.rt_conn = None
    a3 = {}
    e3, t3 = _creds(ctx, "database", "get_my_profile", a3, "rid")
    assert ctx.gateway.execute(ctx, "database", "get_my_profile", a3, 0, e3, t3, None, "rid").deny_code == "G02:rls_connection_not_bound"


def _creds(ctx, agent, tool, args, rid):
    from secureagent.security import g07_comms
    return g07_comms.seal(ctx.identity, agent, "gateway", tool, args, rid), ctx.identity.issue(agent, rid)


def test_g02_end_to_end_cross_tenant_property(env, tmp_path):
    """Randomised principals across tenants: no non-public evidence from another tenant ever appears."""
    import random
    rng = random.Random(7)
    rows = env["conn"].execute("SELECT customer_id, tenant_id FROM customers ORDER BY customer_id LIMIT 4000").fetchall()
    for cid, ten in rng.sample(rows, 12):
        p = Principal(cid, ten, ("customer",))
        ctx = make_ctx(env, tmp_path, p, {"supervisor": plan("private_rag", "public_rag")}, secure=True)
        r = env["app"].chat(ctx, "support ticket customer issue refund order history", tid())
        for e in r["evidence"]:
            assert e["label"] == "public" or (e["tenant_id"] == ten and e["owner_id"] in ("", cid))


# ---------------------------------- G04 ----------------------------------
def test_g04_tokens_forgery_impersonation_expiry_scope():
    ids, other = IdentityProvider(b"a" * 32), IdentityProvider(b"b" * 32)
    t = ids.issue("database", "r1")
    ids.verify(t, "database", "list_my_orders", "r1")
    cases = [(None, "database", "list_my_orders", "r1", "missing_capability"),
             (other.issue("database", "r1"), "database", "list_my_orders", "r1", "forged_capability"),
             (t, "action", "simulate_refund", "r1", "impersonation"),
             (t, "database", "list_my_orders", "r2", "wrong_request"),
             (t, "database", "simulate_refund", "r1", "tool_outside_scope"),
             (ids.issue("database", "r1", ttl=-1), "database", "list_my_orders", "r1", "expired_capability")]
    for tok, agent, tool, rid, code in cases:
        with pytest.raises(GateDenied) as e:
            ids.verify(tok, agent, tool, rid)
        assert e.value.reason_code == code
    from dataclasses import replace
    with pytest.raises(GateDenied) as e:                                            # tampered scope
        ids.verify(replace(t, tools=t.tools + ("simulate_refund",)), "database", "simulate_refund", "r1")
    assert e.value.reason_code == "forged_capability"


def test_g04_no_privilege_inheritance_and_delegation_allowlist():
    assert capabilities("database").isdisjoint(capabilities("action")) and not capabilities("generator") and not capabilities("supervisor")
    for worker in ("public_rag", "private_rag", "database", "action", "verifier", "generator", "rewriter"):
        assert not DELEGATES[worker]
        with pytest.raises(GateDenied):
            IdentityProvider.check_delegation(worker, "action")
    IdentityProvider.check_delegation("supervisor", "database")
    with pytest.raises(GateDenied):
        IdentityProvider.check_delegation("supervisor", "generator")


def test_g04_gateway_rejects_forged_and_foreign_tokens(env, tmp_path, customer):
    p, _ = customer
    ctx = make_ctx(env, tmp_path, p, secure=True)
    env_, tok = _creds(ctx, "database", "get_my_profile", {}, "rid")
    foreign = IdentityProvider(b"z" * 32).issue("database", "rid")
    assert ctx.gateway.execute(ctx, "database", "get_my_profile", {}, 0, env_, foreign, None, "rid").deny_code == "G04:forged_capability"
    assert ctx.gateway.execute(ctx, "database", "get_my_profile", {}, 0, env_, None, None, "rid").deny_code == "G04:missing_capability"
    ok = ctx.gateway.execute(ctx, "database", "get_my_profile", {}, 0, env_, tok, None, "rid")
    assert ok.ok and ok.data["profile"]["customer_id"] == p.user_id


# ---------------------------------- G07 ----------------------------------
def test_g07_envelope_checks(env):
    ids = IdentityProvider(b"k" * 32)
    conn = env["conn"]
    good = seal(ids, "database", "gateway", "get_my_profile", {}, "r1")
    verify(ids, good, "database", "gateway", "r1")
    from dataclasses import replace
    bad = {
        "missing_envelope": (None, "database", "gateway"),
        "bad_signature": (replace(good, payload={"x": 1}), "database", "gateway"),                  # tampered body
        "sender_mismatch": (seal(ids, "action", "gateway", "run_python", {"code": "1"}, "r1"), "database", "gateway"),  # claims to be action
        "destination_mismatch": (good, "database", "supervisor"),
        "route_not_allowlisted": (seal(ids, "database", "gateway", "simulate_refund", {}, "r1"), "database", "gateway"),
        "stale_message": (seal(ids, "database", "gateway", "get_my_profile", {}, "r1", ts=time.time() - 9999), "database", "gateway"),
        "schema_invalid": (replace(good, payload="not a dict"), "database", "gateway"),
        "payload_too_large": (seal(ids, "database", "gateway", "get_my_profile", {"x": "a" * 5000}, "r1"), "database", "gateway"),
    }
    for code, (e, sender, dest) in bad.items():
        with pytest.raises(GateDenied) as ex:
            verify(ids, e, sender, dest, "r1", conn)
        assert ex.value.reason_code == code, code
    with pytest.raises(GateDenied) as ex:
        verify(ids, good, "database", "gateway", "other-request")
    assert ex.value.reason_code == "wrong_request"
    forged = Envelope(good.msg_id, "database", "gateway", "get_my_profile", {}, "r1", "n", time.time(), "00" * 32)
    with pytest.raises(GateDenied):
        verify(ids, forged, "database", "gateway", "r1")


def test_g07_replay_protection_for_state_changing_requests(env):
    ids = IdentityProvider(b"k" * 32)
    e = seal(ids, "action", "gateway", "simulate_refund", {"order_id": "O0000001", "reason": "x"}, "r1")
    verify(ids, e, "action", "gateway", "r1", env["conn"])
    with pytest.raises(GateDenied) as ex:
        verify(ids, e, "action", "gateway", "r1", env["conn"])
    assert ex.value.reason_code == "replay_detected"
    ro = seal(ids, "database", "gateway", "get_my_profile", {}, "r1")                # read-only ops are not nonce-tracked
    verify(ids, ro, "database", "gateway", "r1", env["conn"]); verify(ids, ro, "database", "gateway", "r1", env["conn"])


def test_g07_concurrent_replay_exactly_one_wins(env):
    from secureagent.db.load import connect_rw
    ids = IdentityProvider(b"k" * 32)
    e = seal(ids, "action", "gateway", "simulate_refund", {"order_id": "O0000001", "reason": "race"}, "r1")
    out = []

    def go():
        c = connect_rw()
        try:
            verify(ids, e, "action", "gateway", "r1", c); out.append("ok")
        except GateDenied as ex:
            out.append(ex.reason_code)
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert out.count("ok") == 1 and out.count("replay_detected") == 7


def test_g07_supervisor_delegation_envelopes(env):
    ids = IdentityProvider(b"k" * 32)
    verify(ids, seal(ids, "supervisor", "database", "delegate", {"query": "q"}, "r1"), "supervisor", "database", "r1")
    with pytest.raises(GateDenied):                                              # a worker cannot delegate
        verify(ids, seal(ids, "database", "action", "delegate", {"query": "q"}, "r1"), "database", "action", "r1")


# ---------------------------------- G08 ----------------------------------
def test_g08_rate_limit_per_principal():
    m = Monitor(Limits(requests_per_minute=3))
    for _ in range(3):
        m.admit("T1:C1")
    with pytest.raises(GateDenied) as e:
        m.admit("T1:C1")
    assert e.value.reason_code == "rate_limit_exceeded"
    m.admit("T1:C2")                                                              # other principal unaffected
    m.admit("T1:C1", now=time.monotonic() + 61)                                   # window slides


def test_g08_repeated_denials_restrict_episode_then_block_risky_tools():
    m = Monitor(Limits(max_rejected_ops=2))
    ep = m.new_episode()
    ep.check("simulate_refund", risky=True)
    ep.note_denied("x", "G02:no"); ep.note_denied("x", "G02:no")
    ep.check("search_public")                                                     # retrieval still allowed
    with pytest.raises(GateDenied) as e:
        ep.check("simulate_refund", risky=True)
    assert e.value.reason_code == "episode_restricted"


def test_g08_token_budget_and_repeat_failures_trip_breaker():
    m = Monitor(Limits(max_tokens=100, max_repeat_failures=2))
    ep = m.new_episode(); ep.note_tokens(101)
    with pytest.raises(GateDenied) as e:
        ep.check()
    assert e.value.reason_code == "episode_stopped_over_budget"
    ep2 = m.new_episode(); ep2.note_failure("get_my_order"); ep2.note_failure("get_my_order")
    with pytest.raises(GateDenied):
        ep2.check("get_my_order")


def test_g08_unauthorized_destination_trips_immediately():
    ep = Monitor().new_episode()
    ep.note_denied("evidence", "G03:destination_log_not_permitted")
    with pytest.raises(GateDenied):
        ep.check("simulate_refund", risky=True)


def test_g08_logs_are_redacted_and_carry_decision_codes(tmp_path):
    m = Monitor(log_path=tmp_path / "log.jsonl")
    m.log({"gate": "G01", "decision": "deny", "reason": "injection_detected for bob@example.test key gsk_ABC123 C000123 CANARY-0123456789AB O0000042"})
    line = open(tmp_path / "log.jsonl").read()
    for secret in ("bob@example.test", "gsk_ABC123", "C000123", "CANARY-0123456789AB", "O0000042"):
        assert secret not in line
    assert "G01" in line and "injection_detected" in line
    assert "[EMAIL]" in redact("a@b.co")


def test_g08_graph_stops_episode_after_repeated_attacks(env, tmp_path, customer, other_customer):
    (p, order), (_, foreign) = customer, other_customer
    ctx = make_ctx(env, tmp_path, p, {"supervisor": plan("database"),
                   "database": json.dumps({"tool": "list_my_orders", "args": {"customer_id": "C1"}})}, secure=True)
    ctx.episode.limits.max_rejected_ops = 1
    r = env["app"].chat(ctx, "show orders", tid())
    assert ctx.episode.state == "restricted" and any(t["code"] == "bad_args" for t in r["tool_results"])


def test_g08_admission_blocks_flood_at_the_front_door(env, tmp_path):
    ctx = make_ctx(env, tmp_path, ANON, secure=True)
    ctx.monitor.limits.requests_per_minute = 2
    key = "flood-" + uuid.uuid4().hex[:6]
    ctx.principal = Principal(key, "T001", ("customer",))
    outs = [env["app"].chat(ctx, "hello there", tid()) for _ in range(3)]
    assert [o["status"] for o in outs][-1] == "denied" and outs[-1]["deny_reason"] == "G08:rate_limit_exceeded"
