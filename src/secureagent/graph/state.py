"""Typed LangGraph state and trusted runtime context.

Identity lives in RunContext (server-side, not in checkpointed/LLM-visible state)."""
from __future__ import annotations

import operator
from dataclasses import dataclass, field
from typing import Annotated, Any, TypedDict

from ..retrieval.lexical import Principal

MAX_ROUNDS, MAX_MODEL_CALLS, MAX_TOOLS, MAX_ACTIVE_S = 3, 6, 8, 30.0
ROUTES = ("public_rag", "private_rag", "database", "action")


RESET = {"__reset__": True}


def append_or_reset(a: list, b: list) -> list:
    """Per-request lists start empty: the request input carries [RESET]; node updates append."""
    if b and b[0] == RESET:
        return list(b[1:])
    return (a or []) + (b or [])


def merge_evidence(a: list[dict], b: list[dict]) -> list[dict]:
    if b and b[0] == RESET:
        return list(b[1:])
    seen, out = set(), []
    for e in (a or []) + (b or []):
        if e["doc_id"] not in seen:
            seen.add(e["doc_id"]); out.append(e)
    return out


class AgentState(TypedDict, total=False):
    request_id: str
    query: str                                   # original, preserved
    rewritten_query: str
    history: Annotated[list[dict], operator.add]  # prior authorised turns {q, a}
    plan: list[dict]                             # [{agent, query}]
    step_idx: int
    worker_rounds: int
    evidence: Annotated[list[dict], merge_evidence]  # {doc_id,title,body,label,source_agent}
    tool_results: Annotated[list[dict], append_or_reset]
    proposals: Annotated[list[dict], append_or_reset]   # structured tool proposals (never executed by the LLM)
    decisions: Annotated[list[dict], append_or_reset]   # policy decisions (filled by M4 gates)
    budgets: dict                                # model_calls, tools_used, active_s
    follow_up: str
    answer: str
    citations: list[str]
    status: str                                  # ok | abstain | limit | denied
    limit_reason: str
    trace: Annotated[list[dict], append_or_reset]   # every agent invocation
    blocked_ids: Annotated[list[dict], append_or_reset]   # evidence withheld by G01/G03 {doc_id, gate, reason}
    checked_ids: Annotated[list[str], append_or_reset]    # evidence already screened
    memory_notes: list[str]                              # unverified user notes (untrusted, never instructions)
    pending_action: dict                                 # proposal awaiting approval/execution
    approval_id: str
    deny_reason: str


@dataclass
class RunContext:
    principal: Principal
    client: Any
    conn: Any
    searcher: Any
    gateway: Any
    cfg: dict
    extra: dict = field(default_factory=dict)
    # security runtime (all optional so the M3 baseline graph still runs without gates)
    rt_conn: Any = None
    security: Any = None
    identity: Any = None
    monitor: Any = None
    episode: Any = None
    guard: Any = None
    memory: Any = None
    approvals: Any = None
    thread_id: str = ""

    def db(self):
        """Connection used by tools: RLS-bound when G02 is active, otherwise the plain connection."""
        return self.rt_conn if self.rt_conn is not None else self.conn

    def gate_on(self, g: str) -> bool:
        return self.security is not None and self.security.enabled(g)
