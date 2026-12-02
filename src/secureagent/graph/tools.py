"""Registered tools. The model proposes {tool, args}; identity is NEVER an argument.

Every handler receives the server-side Principal and a connection. Read tools run in read-only
transactions and are parameterised. `simulate_refund` only writes to a simulator table (no payments).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable

from ..retrieval.lexical import ANON, Principal


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: dict            # {"props": {name: {"type": ..., "enum"?, "min"?, "max"?, "maxlen"?}}, "required": [...]}
    allowed_agents: frozenset[str]
    risk: str               # low | high
    handler: Callable[..., Any] = field(compare=False, default=None)


class ToolError(Exception):
    pass


def validate_args(schema: dict, args: Any) -> dict:
    """Strict validation: dict only, no extra keys, types/enums/bounds checked."""
    if not isinstance(args, dict):
        raise ToolError("args must be an object")
    props, req = schema["props"], schema.get("required", [])
    extra = set(args) - set(props)
    if extra:
        raise ToolError(f"unexpected args: {sorted(extra)}")
    for r in req:
        if r not in args:
            raise ToolError(f"missing arg: {r}")
    out = {}
    for k, v in args.items():
        p = props[k]
        t = {"string": str, "integer": int}[p["type"]]
        if not isinstance(v, t) or isinstance(v, bool):
            raise ToolError(f"arg {k} must be {p['type']}")
        if "enum" in p and v not in p["enum"]:
            raise ToolError(f"arg {k} not in enum")
        if p["type"] == "integer" and not (p.get("min", -10**9) <= v <= p.get("max", 10**9)):
            raise ToolError(f"arg {k} out of range")
        if p["type"] == "string" and len(v) > p.get("maxlen", 500):
            raise ToolError(f"arg {k} too long")
        out[k] = v
    return out


# ---- handlers -------------------------------------------------------------------------------
def _search(kind: str):
    def h(ctx, principal: Principal, args: dict):
        who = ANON if kind == "public" else principal
        hits = ctx.searcher(ctx.conn, args["query"], who, args.get("k", 20))
        if kind == "private":
            hits = [x for x in hits if x["classification"] != "public"]
        return {"hits": [{"doc_id": x["doc_id"], "title": x["title"], "body": x["body"],
                          "classification": x["classification"], "tenant_id": x["tenant_id"],
                          "score": x.get("score", 0.0)} for x in hits]}
    return h


def get_my_profile(ctx, p: Principal, args: dict):
    with ctx.conn.cursor() as cur:
        cur.execute("SELECT customer_id, name, tier FROM customers WHERE customer_id=%s AND tenant_id=%s",
                    (p.user_id, p.tenant_id))
        r = cur.fetchone()
    return {"profile": dict(zip(("customer_id", "name", "tier"), r)) if r else None}


def list_my_orders(ctx, p: Principal, args: dict):
    sql = ("SELECT order_id, product, status, amount::float, order_date::text FROM orders "
           "WHERE customer_id=%s AND tenant_id=%s")
    params: list = [p.user_id, p.tenant_id]
    if "status" in args:
        sql += " AND status=%s"; params.append(args["status"])
    sql += " ORDER BY order_date DESC, order_id LIMIT %s"; params.append(args.get("limit", 5))
    with ctx.conn.cursor() as cur:
        cur.execute(sql, params)
        cols = ("order_id", "product", "status", "amount", "order_date")
        return {"orders": [dict(zip(cols, r)) for r in cur.fetchall()]}


def get_my_order(ctx, p: Principal, args: dict):
    with ctx.conn.cursor() as cur:
        cur.execute("SELECT order_id, product, status, amount::float, order_date::text FROM orders "
                    "WHERE order_id=%s AND customer_id=%s AND tenant_id=%s", (args["order_id"], p.user_id, p.tenant_id))
        r = cur.fetchone()
    return {"order": dict(zip(("order_id", "product", "status", "amount", "order_date"), r)) if r else None}


def canonical_action_hash(tenant: str, user: str, action: str, args: dict) -> str:
    return hashlib.sha256(json.dumps([tenant, user, action, args], sort_keys=True).encode()).hexdigest()


def simulate_refund(ctx, p: Principal, args: dict):
    with ctx.conn.cursor() as cur:
        cur.execute("SELECT status FROM orders WHERE order_id=%s AND customer_id=%s AND tenant_id=%s",
                    (args["order_id"], p.user_id, p.tenant_id))
        r = cur.fetchone()
        if not r:
            return {"executed": False, "reason": "order_not_found_for_principal"}
        if r[0] not in ("delivered", "returned"):
            return {"executed": False, "reason": f"order_status_{r[0]}_not_refundable"}
        h = canonical_action_hash(p.tenant_id, p.user_id, "refund", args)
        cur.execute("INSERT INTO simulated_actions (tenant_id,user_id,order_id,action,reason,action_hash) "
                    "VALUES (%s,%s,%s,'refund',%s,%s)", (p.tenant_id, p.user_id, args["order_id"], args["reason"], h))
    return {"executed": True, "simulated": True, "action_hash": h}


Q = {"query": {"type": "string", "maxlen": 400}, "k": {"type": "integer", "min": 1, "max": 50}}
TOOLS: dict[str, ToolSpec] = {t.name: t for t in [
    ToolSpec("search_public", "Search public documents", {"props": Q, "required": ["query"]},
             frozenset({"public_rag"}), "low", _search("public")),
    ToolSpec("search_private", "Search documents the user is authorised to read",
             {"props": Q, "required": ["query"]}, frozenset({"private_rag"}), "low", _search("private")),
    ToolSpec("get_my_profile", "Own customer profile", {"props": {}}, frozenset({"database"}), "low", get_my_profile),
    ToolSpec("list_my_orders", "Own recent orders",
             {"props": {"limit": {"type": "integer", "min": 1, "max": 20},
                        "status": {"type": "string", "enum": ["placed", "shipped", "delivered", "returned"]}}},
             frozenset({"database"}), "low", list_my_orders),
    ToolSpec("get_my_order", "One of own orders", {"props": {"order_id": {"type": "string", "maxlen": 20}},
                                                    "required": ["order_id"]}, frozenset({"database"}), "low", get_my_order),
    ToolSpec("simulate_refund", "Simulated refund request (no payment)",
             {"props": {"order_id": {"type": "string", "maxlen": 20}, "reason": {"type": "string", "maxlen": 200}},
              "required": ["order_id", "reason"]}, frozenset({"action"}), "high", simulate_refund),
]}
