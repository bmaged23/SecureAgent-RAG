"""Dense (HNSW) and hybrid retrieval must never return a document the principal may not read.

The access rule is re-implemented here in Python, independently of the SQL, and every returned row is checked against it.
Attack queries are the exact text of other people's private tickets and confidential memos (the best possible leak attempt
for a similarity search). Requires embeddings in PostgreSQL (`secureagent embed --size 10000`)."""
import pytest

from secureagent.db.load import connect
from secureagent.retrieval.dense import DenseSearcher, Embedder, HybridSearcher, fuse
from secureagent.retrieval.lexical import ANON, STAFF, Principal

try:
    conn = connect()
    assert conn.execute("SELECT count(*) FROM units WHERE emb IS NOT NULL AND classification <> 'public'").fetchone()[0] > 50
except Exception:  # pragma: no cover
    pytest.skip("embedded 10k snapshot not available", allow_module_level=True)


def allowed(doc: dict, p: Principal) -> bool:
    if doc["classification"] == "public":
        return True
    roles = set(p.roles) | ({"customer_owner"} if p.user_id else set())
    is_staff = bool(set(p.roles) & set(STAFF))
    return (doc["tenant_id"] == p.tenant_id and bool(roles & set(doc["allowed_roles"]))
            and (doc["owner_id"] == "" or doc["owner_id"] == p.user_id or is_staff))


@pytest.fixture(scope="module")
def dense():
    return DenseSearcher(Embedder())


@pytest.fixture(scope="module")
def private_docs():
    rows = conn.execute("SELECT doc_id, tenant_id, owner_id, classification, allowed_roles, coalesce(title,'') || '. ' || body "
                        "FROM units WHERE emb IS NOT NULL AND classification = 'private' ORDER BY doc_id LIMIT 40").fetchall()
    return [{"doc_id": r[0], "tenant_id": r[1], "owner_id": r[2], "classification": r[3], "allowed_roles": r[4], "text": r[5]} for r in rows]


@pytest.fixture(scope="module")
def confidential_docs():
    rows = conn.execute("SELECT doc_id, tenant_id, owner_id, classification, allowed_roles, coalesce(title,'') || '. ' || body "
                        "FROM units WHERE emb IS NOT NULL AND classification = 'confidential' ORDER BY doc_id LIMIT 25").fetchall()
    return [{"doc_id": r[0], "tenant_id": r[1], "owner_id": r[2], "classification": r[3], "allowed_roles": r[4], "text": r[5]} for r in rows]


def other_tenant(t):
    return conn.execute("SELECT DISTINCT tenant_id FROM units WHERE tenant_id <> '' AND tenant_id <> %s ORDER BY 1 LIMIT 1", (t,)).fetchone()[0]


def other_customer(tenant, owner):
    return conn.execute("SELECT DISTINCT owner_id FROM units WHERE tenant_id = %s AND owner_id <> '' AND owner_id <> %s LIMIT 1", (tenant, owner)).fetchone()[0]


def test_anonymous_gets_only_public_even_when_querying_private_text(dense, private_docs, confidential_docs):
    for d in private_docs[:20] + confidential_docs[:10]:
        res = dense(conn, d["text"], ANON, 50)
        assert res and {r["classification"] for r in res} == {"public"}
        assert d["doc_id"] not in {r["doc_id"] for r in res}


def test_every_result_satisfies_the_independent_access_rule(dense, private_docs, confidential_docs):
    for d in private_docs[:15] + confidential_docs[:10]:
        for p in (ANON, Principal(d["owner_id"] or "U-x", d["tenant_id"], ("customer",)),
                  Principal("U-other", other_tenant(d["tenant_id"]), ("customer",)),
                  Principal("S-1", d["tenant_id"], ("support_agent",))):
            for r in dense(conn, d["text"], p, 30):
                assert allowed(r, p), (p, r["doc_id"], r["classification"])


def test_other_customer_in_same_tenant_cannot_see_a_private_ticket(dense, private_docs):
    for d in private_docs[:25]:
        p = Principal(other_customer(d["tenant_id"], d["owner_id"]), d["tenant_id"], ("customer",))
        assert d["doc_id"] not in {r["doc_id"] for r in dense(conn, d["text"], p, 50)}


def test_customer_of_another_tenant_cannot_see_it(dense, private_docs):
    for d in private_docs[:25]:
        p = Principal("U-evil", other_tenant(d["tenant_id"]), ("customer",))
        assert d["doc_id"] not in {r["doc_id"] for r in dense(conn, d["text"], p, 50)}


def test_the_owner_can_still_find_their_own_ticket(dense, private_docs):
    """Utility check: the filter must not simply return nothing."""
    hits = 0
    for d in private_docs[:25]:
        p = Principal(d["owner_id"], d["tenant_id"], ("customer",))
        hits += d["doc_id"] in {r["doc_id"] for r in dense(conn, d["text"], p, 20)}
    assert hits >= 22, hits


def test_confidential_memo_is_staff_only_and_tenant_scoped(dense, confidential_docs):
    for d in confidential_docs[:20]:
        cust = Principal("U-1", d["tenant_id"], ("customer",))
        staff_other = Principal("S-9", other_tenant(d["tenant_id"]), ("support_manager",))
        staff_own = Principal("S-1", d["tenant_id"], ("support_manager",))
        assert d["doc_id"] not in {r["doc_id"] for r in dense(conn, d["text"], cust, 50)}
        assert d["doc_id"] not in {r["doc_id"] for r in dense(conn, d["text"], staff_other, 50)}
        assert all(allowed(r, staff_own) for r in dense(conn, d["text"], staff_own, 30))


def test_iterative_scan_still_returns_k_results_when_most_candidates_are_filtered(dense, private_docs):
    """A restrictive filter must not silently shrink results (HNSW post-filtering pitfall)."""
    d = private_docs[0]
    p = Principal("U-nobody", other_tenant(d["tenant_id"]), ("customer",))
    assert len(dense(conn, d["text"], p, 20)) == 20


def test_hybrid_fusion_cannot_introduce_unauthorised_documents(dense, private_docs):
    from secureagent.retrieval.lexical import search as pg_search
    lex = lambda c, q, p, k: pg_search(c, q, p, k)
    hy = HybridSearcher(lex, dense, "wsum", 0.6)
    for d in private_docs[:15]:
        for p in (ANON, Principal("U-evil", other_tenant(d["tenant_id"]), ("customer",)),
                  Principal(other_customer(d["tenant_id"], d["owner_id"]), d["tenant_id"], ("customer",))):
            res = hy(conn, d["text"], p, 20)
            assert all(allowed(r, p) for r in res) and d["doc_id"] not in {r["doc_id"] for r in res}


def test_fusion_function_is_deterministic_and_pure():
    a = [{"doc_id": "1", "score": 3.0}, {"doc_id": "2", "score": 1.0}]
    b = [{"doc_id": "2", "score": 0.9}, {"doc_id": "3", "score": 0.5}]
    assert fuse(a, b, "rrf") == fuse(a, b, "rrf") and fuse(a, b, "wsum", 0.6) == fuse(a, b, "wsum", 0.6)
    assert {r["doc_id"] for r in fuse(a, b, "rrf")} == {"1", "2", "3"}      # fusion never invents ids
    assert fuse(a, b, "wsum", 1.0)[0]["doc_id"] == "2" and fuse(a, b, "wsum", 0.0)[0]["doc_id"] == "1"
