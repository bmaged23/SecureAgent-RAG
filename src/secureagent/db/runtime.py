"""RLS-bound runtime connection (role app_runtime, not owner, no BYPASSRLS)."""
from __future__ import annotations

import os
from pathlib import Path

import psycopg

from ..retrieval.lexical import STAFF, Principal
from .load import DSN

RT_DSN = os.environ.get("SECUREAGENT_RT_DSN", "postgresql://app_runtime:app_runtime_dev@127.0.0.1:5433/secureagent")


def migrate(conn=None, root: Path | None = None) -> None:
    root = root or Path(__file__).resolve().parents[3]
    c = conn or psycopg.connect(DSN, autocommit=True)
    for f in sorted((root / "migrations").glob("*.sql")):
        c.execute(f.read_text())


def bind_runtime_conn(p: Principal):
    """Open a connection whose session settings carry this request's identity (set by the server, not the model)."""
    c = psycopg.connect(RT_DSN, autocommit=True)
    roles = list(p.roles) + (["customer_owner"] if p.user_id else [])
    for k, v in {"app.tenant_id": p.tenant_id, "app.user_id": p.user_id, "app.roles": ",".join(roles),
                 "app.staff": "1" if set(p.roles) & set(STAFF) else "0"}.items():
        c.execute("SELECT set_config(%s, %s, false)", (k, v))
    return c
