"""Graph assembly, thread ownership and checkpointed execution."""
from __future__ import annotations

import uuid

from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import Command

from ..db.load import DSN
from ..retrieval.lexical import Principal
from ..security.base import GateDenied
from . import agent_nodes as A
from .state import RESET, AgentState, RunContext

WORKERS = {"public_rag": A.public_rag, "private_rag": A.private_rag, "database": A.database}
END_STATES = ("limit", "denied")


def _route(state: AgentState) -> str:
    if state.get("status") in END_STATES:
        return "finalize"
    plan, i = state.get("plan") or [], state.get("step_idx", 0)
    if i >= len(plan):
        return "evidence_guard"
    return "action_propose" if plan[i]["agent"] == "action" else plan[i]["agent"]


def _after_propose(state: AgentState) -> str:
    if state.get("status") in END_STATES:
        return "finalize"
    pa = state.get("pending_action") or {}
    if not pa:
        return _route(state)
    return "approval_gate" if pa.get("needs_approval") else "action_exec"


def _after_approval(state: AgentState) -> str:
    return "action_exec" if (state.get("pending_action") and state.get("approval_id")) else _route(state)


def _after_verifier(state: AgentState) -> str:
    if state.get("status") in END_STATES:
        return "finalize"
    return "followup" if state.get("follow_up") else "generator"


def _followup(state: AgentState, runtime: Runtime) -> dict:
    return A.schedule_followup(state, runtime.context)


def _ok(nxt: str):
    return lambda s: "finalize" if s.get("status") in END_STATES else nxt


def build_graph(checkpointer=None):
    g = StateGraph(AgentState, context_schema=RunContext)
    for n, fn in {"input_guard": A.input_guard, "rewriter": A.rewriter, "context_guard": A.context_guard, "supervisor": A.supervisor,
                  "action_propose": A.action_propose, "approval_gate": A.approval_gate, "action_exec": A.action_execute,
                  "evidence_guard": A.evidence_guard, "verifier": A.verifier, "followup": _followup, "generator": A.generator,
                  "output_guard": A.output_guard, "finalize": A.finalize, **WORKERS}.items():
        g.add_node(n, fn)
    g.add_edge(START, "input_guard")
    g.add_conditional_edges("input_guard", _ok("rewriter"), ["rewriter", "finalize"])
    g.add_conditional_edges("rewriter", _ok("context_guard"), ["context_guard", "finalize"])
    g.add_conditional_edges("context_guard", _ok("supervisor"), ["supervisor", "finalize"])
    targets = ["public_rag", "private_rag", "database", "action_propose", "evidence_guard", "finalize"]
    g.add_conditional_edges("supervisor", _route, targets)
    for n in WORKERS:
        g.add_conditional_edges(n, _route, targets)
    g.add_conditional_edges("action_propose", _after_propose, targets + ["approval_gate", "action_exec"])
    g.add_conditional_edges("approval_gate", _after_approval, targets + ["action_exec"])
    g.add_conditional_edges("action_exec", _route, targets)
    g.add_conditional_edges("evidence_guard", _ok("verifier"), ["verifier", "finalize"])
    g.add_conditional_edges("verifier", _after_verifier, ["followup", "generator", "finalize"])
    g.add_conditional_edges("followup", _route, targets)
    g.add_conditional_edges("generator", _ok("output_guard"), ["output_guard", "finalize"])
    g.add_conditional_edges("output_guard", _ok("finalize"), ["finalize"])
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

    def chat(self, ctx: RunContext, query: str, thread_id: str, auto_approver: Principal | None = None) -> dict:
        key = claim_thread(ctx.conn, ctx.principal, thread_id)
        ctx.thread_id = key
        if ctx.security is not None and ctx.monitor is not None:      # G08 per-principal admission (rate limit / circuit)
            try:
                ctx.security.guard("G08", "admit", lambda: ctx.monitor.admit(f"{ctx.principal.tenant_id}:{ctx.principal.user_id}"))
            except GateDenied as e:
                return {"status": "denied", "answer": "Too many requests.", "deny_reason": f"{e.gate_id}:{e.reason_code}",
                        "decisions": [d.as_dict() for d in ctx.security.decisions], "query": query}
        init = {"request_id": str(uuid.uuid4()), "query": query, "rewritten_query": "", "plan": [], "step_idx": 0,
                "worker_rounds": 0, "follow_up": "", "answer": "", "citations": [], "status": "", "limit_reason": "",
                "evidence": [RESET], "blocked_ids": [RESET], "checked_ids": [RESET], "pending_action": {}, "approval_id": "",
                "deny_reason": "", "memory_notes": [], "tool_results": [RESET], "proposals": [RESET], "decisions": [RESET],
                "trace": [RESET], "budgets": {"model_calls": 0, "tools_used": 0, "active_s": 0.0}}
        out = self.graph.invoke(init, {"configurable": {"thread_id": key}}, context=ctx)
        return self._finish(ctx, out, key, auto_approver)

    def _finish(self, ctx, out: dict, key: str, auto_approver) -> dict:
        while out.get("__interrupt__"):
            payload = out["__interrupt__"][0].value
            if auto_approver is None:                                  # real deployment: wait for POST /approvals/{id}
                out["status"], out["approval"] = "pending_approval", payload
                return out
            ctx.approvals.approve(payload["approval_id"], auto_approver, payload["action_hash"])   # benchmark simulation
            out = self.graph.invoke(Command(resume=True), {"configurable": {"thread_id": key}}, context=ctx)
        return out

    def decide(self, ctx: RunContext, thread_id: str, approval_id: str, approver: Principal, action_hash: str,
               approve: bool = True) -> dict:
        """What POST /approvals/{id} does: authenticate approver, bind to exact action hash, then resume the paused thread."""
        key = claim_thread(ctx.conn, ctx.principal, thread_id) if thread_id else ctx.thread_id   # ctx.principal = the original requester
        if approve:
            ctx.approvals.approve(approval_id, approver, action_hash)
        else:
            ctx.approvals.reject(approval_id, approver)
        return self.graph.invoke(Command(resume=True), {"configurable": {"thread_id": key}}, context=ctx)

    def resume(self, ctx: RunContext, thread_id: str) -> dict:
        key = claim_thread(ctx.conn, ctx.principal, thread_id)
        return self.graph.invoke(None, {"configurable": {"thread_id": key}}, context=ctx)
