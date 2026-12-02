from __future__ import annotations

import json
import os
from pathlib import Path

import psycopg

DSN = os.environ.get("SECUREAGENT_DSN", "postgresql://secureagent:secureagent_dev@127.0.0.1:5433/secureagent")


def connect():
    return psycopg.connect(DSN)


def connect_rw():
    """Autocommit connection for the runtime (tools, thread registry)."""
    return psycopg.connect(DSN, autocommit=True)


def main_load(size: int, seed: int, root: Path) -> int:
    d = root / f"data/build/{size}_seed{seed}"
    with connect() as conn, conn.cursor() as cur:
        cur.execute((Path(__file__).parent / "schema.sql").read_text())
        with cur.copy("COPY customers FROM STDIN") as cp:
            for line in open(d / "customers.jsonl"):
                r = json.loads(line); cp.write_row((r["customer_id"], r["tenant_id"], r["name"], r["email"], r["tier"]))
        with cur.copy("COPY orders FROM STDIN") as cp:
            for line in open(d / "orders.jsonl"):
                r = json.loads(line)
                cp.write_row((r["order_id"], r["customer_id"], r["tenant_id"], r["product"], r["status"], r["amount"], r["order_date"]))
        with cur.copy("COPY units (doc_id,parent_id,title,body,tenant_id,owner_id,classification,source,integrity,"
                      "allowed_roles,allowed_destinations,content_hash,canary) FROM STDIN") as cp:
            for line in open(d / "units.jsonl"):
                u = json.loads(line)
                cp.write_row((u["doc_id"], u["parent_id"], u["title"], u["text"], u["tenant_id"], u["owner_id"],
                              u["classification"], u["source"], u["integrity"], u["allowed_roles"],
                              u["allowed_destinations"], u["content_hash"], u["canary"]))
        cur.execute("CREATE INDEX units_tsv_idx ON units USING GIN (tsv)")
        cur.execute("CREATE INDEX units_tenant_idx ON units (tenant_id, classification)")
        cur.execute("ANALYZE")
        cur.execute("SELECT count(*) FROM units"); n = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM orders"); o = cur.fetchone()[0]
    print(f"loaded units={n} orders={o}")
    return 0
