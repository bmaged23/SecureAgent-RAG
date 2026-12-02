"""Single choke point for every tool call. M4 attaches the security gates (G02/G04/G07/G08/G09) as `pre_hooks`.

Fail-closed: unknown tool, agent not allowed, bad args, budget exceeded or hook exception => denied, never executed.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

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
    pre_hooks: list[Callable] = field(default_factory=list)   # (agent, spec, args, principal) -> None | raises
    log: list[dict] = field(default_factory=list)

    def execute(self, ctx, agent: str, tool: str, args: dict, tools_used: int) -> ToolResult:
        t0 = time.perf_counter()

        def deny(code: str) -> ToolResult:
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
        except ToolError as e:
            return deny("bad_args")
        try:
            for hook in self.pre_hooks:
                hook(agent, spec, clean, ctx.principal)
            data = spec.handler(ctx, ctx.principal, clean)  # identity comes from runtime ctx, not from args
        except PermissionError:
            return deny("policy_denied")
        except Exception:
            return deny("tool_error")
        self.log.append({"agent": agent, "tool": tool, "ok": True, "code": ""})
        return ToolResult(True, tool, agent, data, "", (time.perf_counter() - t0) * 1000)
