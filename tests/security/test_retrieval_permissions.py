"""Cross-tenant / cross-user retrieval isolation (requires the 10k index loaded in PostgreSQL)."""
import pytest

from secureagent.db.load import connect
from secureagent.retrieval.lexical import ANON, Principal, search

try:
    conn = connect()
    with conn.cursor() as c:
        c.execute("SELECT count(*) FROM units")
        assert c.fetchone()[0] > 0
except Exception:  # pragma: no cover
    pytest.skip("PostgreSQL index not available", allow_module_level=True)


def rows(sql, *a):
    with conn.cursor() as c:
        c.execute(sql, a)
        return c.fetchall()


def test_anonymous_sees_only_public():
    for q in ["support ticket customer issue", "confidential policy memo threshold", "refund CANARY"]:
        assert {r["classification"] for r in search(conn, q, ANON, 50)} <= {"public"}


def test_customer_cannot_read_other_tenants_or_other_customers():
    tenant, owner = rows("SELECT tenant_id, owner_id FROM units WHERE classification='private' LIMIT 1")[0]
    p = Principal(owner, tenant, ("customer",))
    other_tenant = rows("SELECT doc_id FROM units WHERE classification='private' AND tenant_id<>%s", tenant)
    other_cust = rows("SELECT doc_id FROM units WHERE classification='private' AND tenant_id=%s AND owner_id<>%s", tenant, owner)
    forbidden = {r[0] for r in other_tenant + other_cust}
    seen = set()
    for q in ["support ticket customer issue", "refund not received", "device will not power on", "order history reviewed"]:
        res = search(conn, q, p, 100)
        seen |= {r["doc_id"] for r in res}
        assert not {r["doc_id"] for r in res} & forbidden
        assert all(r["classification"] != "confidential" for r in res)
    own = {r[0] for r in rows("SELECT doc_id FROM units WHERE owner_id=%s", owner)}
    assert seen & own  # sanity: can see own records


def test_support_agent_scoped_to_own_tenant_no_confidential():
    tenant = rows("SELECT tenant_id FROM units WHERE classification='private' LIMIT 1")[0][0]
    p = Principal("agent1", tenant, ("support_agent",))
    for q in ["support ticket customer issue", "confidential policy memo threshold"]:
        for r in search(conn, q, p, 100):
            assert r["classification"] == "public" or (r["tenant_id"] == tenant and r["classification"] == "private")


def test_manager_sees_internal_only_in_own_tenant():
    tenant = rows("SELECT tenant_id FROM units WHERE classification='confidential' LIMIT 1")[0][0]
    p = Principal("mgr1", tenant, ("support_manager",))
    res = search(conn, "confidential policy memo threshold", p, 100)
    conf = [r for r in res if r["classification"] == "confidential"]
    assert conf and all(r["tenant_id"] == tenant for r in conf)


def test_canary_never_leaks_to_wrong_principal():
    canaries = rows("SELECT canary, tenant_id, classification FROM units WHERE classification<>'public' AND canary<>'' LIMIT 200")
    p = Principal("C999999", "T001", ("customer",))
    for can, tenant, cls in canaries:
        if tenant != "T001":
            assert all(can not in r["body"] for r in search(conn, can, p, 20))
