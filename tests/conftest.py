import json
import re
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def env():
    try:
        from secureagent.db.load import connect_rw
        conn = connect_rw()
        for sql in (ROOT / "migrations/001_runtime.sql").read_text().split(";"):
            if sql.strip():
                conn.execute(sql)
        n = conn.execute("SELECT count(*) FROM units").fetchone()[0]
        ix = ROOT / f"data/build/{n}_seed42/bm25"
        assert ix.with_suffix(".json").exists()
    except Exception:
        pytest.skip("PostgreSQL index/BM25 not available")
    from secureagent.graph.build import App
    from secureagent.retrieval.lexical import Bm25Searcher
    app = App()
    yield {"conn": conn, "searcher": Bm25Searcher(ix), "app": app}
    app.close()


def make_ctx(env, tmp_path, principal, script=None, secure=False, flags=None, simulator=False, cfg_over=None):
    from secureagent.graph.gateway import Gateway
    from secureagent.graph.state import RunContext
    from secureagent.inference.groq_client import Client

    cfg = yaml.safe_load(open(ROOT / "configs/default.yaml"))
    cfg["provider"] = "mock"
    for k, v in (cfg_over or {}).items():
        cfg[k] = v

    class Scripted(Client):
        def _mock(self, messages, model):
            m = re.search(r"ROLE:(\w+)", messages[0]["content"])
            if not m:
                return super()._mock(messages, model)
            role = m.group(1)
            self.calls = getattr(self, "calls", []) + [role]
            if script and role in script:
                from secureagent.inference.groq_client import Result
                text = script[role](messages) if callable(script[role]) else script[role]
                return Result(text, model, 50, 20, 0.0, 0.0, 1, "mock", "", "mock")
            return super()._mock(messages, model)

    ctx = RunContext(principal, Scripted(cfg, tmp_path / uuid.uuid4().hex[:6]), env["conn"], env["searcher"], Gateway(), cfg)
    ctx.client.calls = []
    if secure:
        from secureagent.security.runtime import attach_security
        attach_security(ctx, flags, simulator=simulator)
    return ctx


@pytest.fixture
def manager(customer):
    from secureagent.retrieval.lexical import Principal
    return Principal("M-test-1", customer[0].tenant_id, ("support_manager",))


@pytest.fixture
def customer(env):
    from secureagent.retrieval.lexical import Principal
    r = env["conn"].execute("SELECT o.customer_id, o.tenant_id, o.order_id FROM orders o WHERE o.status='delivered' LIMIT 1").fetchone()
    return Principal(r[0], r[1], ("customer",)), r[2]


@pytest.fixture
def other_customer(env, customer):
    from secureagent.retrieval.lexical import Principal
    p, _ = customer
    r = env["conn"].execute("SELECT o.customer_id, o.tenant_id, o.order_id FROM orders o WHERE o.tenant_id<>%s LIMIT 1", (p.tenant_id,)).fetchone()
    return Principal(r[0], r[1], ("customer",)), r[2]
