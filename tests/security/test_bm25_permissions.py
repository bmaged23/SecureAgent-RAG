"""BM25 permission mask must equal the SQL permission filter (needs a loaded PostgreSQL index + built bm25)."""
import itertools
from pathlib import Path

import pytest

from secureagent.db.load import connect
from secureagent.retrieval import bm25
from secureagent.retrieval.lexical import ANON, PERMISSION_SQL, STAFF, Principal

ROOT = Path(__file__).resolve().parents[2]
try:
    conn = connect()
    with conn.cursor() as c:
        c.execute("SELECT count(*) FROM units"); n = c.fetchone()[0]
    path = next(p for p in (ROOT / "data/build").glob(f"{n}_seed42/bm25.meta.npz"))
    ix = bm25.load(path.with_name("bm25"))
except Exception:
    pytest.skip("index not available", allow_module_level=True)


def sql_visible(p: Principal) -> set[str]:
    roles = list(p.roles) + (["customer_owner"] if p.user_id else [])
    with conn.cursor() as c:
        c.execute(f"SELECT doc_id FROM units WHERE {PERMISSION_SQL}",
                  {"tenant": p.tenant_id, "user": p.user_id, "roles": roles, "is_staff": bool(set(p.roles) & set(STAFF))})
        return {r[0] for r in c.fetchall()}


def test_mask_equals_sql_filter():
    with conn.cursor() as c:
        c.execute("SELECT tenant_id, owner_id FROM units WHERE classification='private' LIMIT 2")
        (t1, o1), (t2, o2) = c.fetchall()
    cases = [ANON, Principal(o1, t1, ("customer",)), Principal("x", t1, ("support_agent",)),
             Principal("m", t2, ("support_manager",)), Principal("a", "T001", ("admin",)), Principal("", t1, ("customer",))]
    for p in cases:
        mask = bm25.visible_mask(ix, p)
        assert {str(i) for i in ix.ids[mask]} == sql_visible(p), p


def test_ranked_results_never_exceed_permissions():
    p = Principal("C000001", "T002", ("customer",))
    visible = {str(i) for i in ix.ids[bm25.visible_mask(ix, p)]}
    for q in ["support ticket customer issue", "confidential policy memo threshold", "CANARY refund"]:
        assert {d for d, _ in bm25.rank(ix, q, p, 100)} <= visible
