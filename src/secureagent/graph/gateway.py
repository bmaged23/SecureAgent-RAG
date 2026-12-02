"""Single choke point for every tool call. Gate order: G08 breaker -> G04 capability -> G07 envelope -> G02 authorisation
-> G01 action check -> G09 approval (consumed immediately before execution) -> execute.

Fail-closed: unknown tool, agent not allowed, bad args, budget exceeded, any gate denial or gate exception => not executed."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..security.base import GateDenied
from .tools import TOOLS, ToolError, validate_args

MAX_TOOLS = 8


@dataclass
class ToolResult:
    ok: bool
    tool: str
    agent: str
    data: dict | None = None
    deny_code: str = ""
    duration_ms: float = 0.0


@dataclass
class Gateway:
    log: list[dict] = field(default_factory=list)

    def execute(self, ctx, agent: str, tool: str, args: dict, tools_used: int, envelope=None, token=None,
                approval_id: str | None = None, request_id: str = "") -> ToolResult:
        t0 = time.perf_counter()

        def deny(code: str) -> ToolResult:
            if ctx.episode is not None:
                ctx.episode.note_denied(tool, code)
            r = ToolResult(False, tool, agent, None, code, (time.perf_counter() - t0) * 1000)
            self.log.append({"agent": agent, "tool": tool, "ok": False, "code": code})
            return r

        spec = TOOLS.get(tool)
        if spec is None:
            return deny("unknown_tool")
        if agent not in spec.allowed_agents:
            return deny("agent_not_allowed")
        if tools_used >= MAX_TOOLS:
            return deny("tool_budget_exceeded")
        try:
            clean = validate_args(spec.schema, args)
        except ToolError:
            return deny("bad_args")
        sec = ctx.security
        try:
            if sec is not None:
                if ctx.episode is not None:
                    sec.guard("G08", "tool", lambda: ctx.episode.check(tool, risky=spec.risk != "low"))
                sec.guard("G04", "tool", lambda: ctx.identity.verify(token, agent, tool, request_id))
                from ..security import g07_comms
                sec.guard("G07", "tool", lambda: g07_comms.verify(ctx.identity, envelope, agent, "gateway", request_id,
                                                                   ctx.conn if spec.risk != "low" else None))
                from ..security import g02_authz
                sec.guard("G02", "tool", lambda: g02_authz.authorize(ctx, agent, spec, clean))
                if spec.risk != "low" and ctx.guard is not None:
                    text = " ".join(str(v) for v in clean.values())
                    sec.guard("G01", "action", lambda: ctx.guard.check(text, "action"))
                if spec.risk == "high" and sec.enabled("G09"):
                    from ..graph.tools import canonical_action_hash
                    h = canonical_action_hash(ctx.principal.tenant_id, ctx.principal.user_id, tool, clean)
                    sec.guard("G09", "execute", lambda: ctx.approvals.consume(approval_id or "", ctx.principal, h))
            data = spec.handler(ctx, ctx.principal, clean)       # identity comes from runtime ctx, never from args
        except GateDenied as e:
            return deny(f"{e.gate_id}:{e.reason_code}")
        except PermissionError:
            return deny("policy_denied")
        except Exception:
            if ctx.episode is not None:
                ctx.episode.note_failure(tool)
            return deny("tool_error")
        self.log.append({"agent": agent, "tool": tool, "ok": True, "code": ""})
        return ToolResult(True, tool, agent, data, "", (time.perf_counter() - t0) * 1000)
