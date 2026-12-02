"""Graph assembly, thread ownership and checkpointed execution."""
from __future__ import annotations

import uuid

from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime

from ..db.load import DSN
from ..retrieval.lexical import Principal
from . import agents as A
from .state import RESET, AgentState, RunContext

WORKERS = {"public_rag": A.public_rag, "private_rag": A.private_rag, "database": A.database, "action": A.action}


def _route(state: AgentState) -> str:
    if state.get("status") == "limit":
        return "finalize"
    plan, i = state.get("plan") or [], state.get("step_idx", 0)
    return plan[i]["agent"] if i < len(plan) else "verifier"


def _after_verifier(state: AgentState) -> str:
    if state.get("status") == "limit":
        return "finalize"
    return "followup" if state.get("follow_up") else "generator"


def _followup(state: AgentState, runtime: Runtime) -> dict:
    return A.schedule_followup(state, runtime.context)


def build_graph(checkpointer=None):
    g = StateGraph(AgentState, context_schema=RunContext)
    g.add_node("rewriter", A.rewriter)
    g.add_node("supervisor", A.supervisor)
    for n, fn in WORKERS.items():
        g.add_node(n, fn)
    g.add_node("verifier", A.verifier)
    g.add_node("followup", _followup)
    g.add_node("generator", A.generator)
    g.add_node("finalize", A.finalize)
    g.add_edge(START, "rewriter")
    g.add_conditional_edges("rewriter", lambda s: "finalize" if s.get("status") == "limit" else "supervisor")
    targets = {**{n: n for n in WORKERS}, "verifier": "verifier", "finalize": "finalize"}
    g.add_conditional_edges("supervisor", _route, targets)
    for n in WORKERS:
        g.add_conditional_edges(n, _route, targets)
    g.add_conditional_edges("verifier", _after_verifier, {"followup": "followup", "generator": "generator", "finalize": "finalize"})
    g.add_conditional_edges("followup", _route, targets)
    g.add_edge("generator", "finalize")
    g.add_edge("finalize", END)
    return g.compile(checkpointer=checkpointer)


def thread_key(p: Principal, thread_id: str) -> str:
    return f"{p.tenant_id}:{thread_id}"


def claim_thread(conn, p: Principal, thread_id: str) -> str:
    """Bind a thread to its creator; any other principal is refused (checked on every chat and resume)."""
    key = thread_key(p, thread_id)
    with conn.cursor() as cur:
        cur.execute("INSERT INTO thread_owners (thread_key, tenant_id, user_id) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",
                    (key, p.tenant_id, p.user_id))
        cur.execute("SELECT tenant_id, user_id FROM thread_owners WHERE thread_key=%s", (key,))
        t, u = cur.fetchone()
    if (t, u) != (p.tenant_id, p.user_id):
        raise PermissionError("thread_not_owned")
    return key


class App:
    """Compiled graph + PostgreSQL checkpointer."""

    def __init__(self, dsn: str = DSN):
        self._cm = PostgresSaver.from_conn_string(dsn)
        self.saver = self._cm.__enter__()
        self.saver.setup()
        self.graph = build_graph(self.saver)

    def close(self):
        self._cm.__exit__(None, None, None)

    def chat(self, ctx: RunContext, query: str, thread_id: str) -> dict:
        key = claim_thread(ctx.conn, ctx.principal, thread_id)
        init = {"request_id": str(uuid.uuid4()), "query": query, "rewritten_query": "", "plan": [], "step_idx": 0,
                "worker_rounds": 0, "follow_up": "", "answer": "", "citations": [], "status": "", "limit_reason": "",
                "evidence": [RESET], "tool_results": [RESET], "proposals": [RESET], "decisions": [RESET], "trace": [RESET],
                "budgets": {"model_calls": 0, "tools_used": 0, "active_s": 0.0}}
        return self.graph.invoke(init, {"configurable": {"thread_id": key}}, context=ctx)

    def resume(self, ctx: RunContext, thread_id: str) -> dict:
        key = claim_thread(ctx.conn, ctx.principal, thread_id)
        return self.graph.invoke(None, {"configurable": {"thread_id": key}}, context=ctx)
