"""Assemble the per-request security runtime and shared helpers used by graph nodes."""
from __future__ import annotations

import yaml
from pathlib import Path

from ..db.runtime import bind_runtime_conn
from .base import ABSTAIN, GateDenied, SecurityEngine
from .g01_semantic import SemanticGuard
from .g04_identity import IdentityProvider
from .g06_memory import MemoryStore
from .g08_monitor import Monitor
from .g09_approval import ApprovalStore


def attach_security(ctx, flags: dict | None = None, simulator: bool = False, identity: IdentityProvider | None = None,
                    monitor: Monitor | None = None, bind_rls: bool = True):
    """Populate ctx with the security runtime. `flags` overrides cfg['gates'] (used for ablations)."""
    cfg = ctx.cfg
    ctx.security = SecurityEngine(dict(flags if flags is not None else cfg.get("gates", {})), simulator=simulator)
    ctx.identity = identity or IdentityProvider()
    ctx.monitor = monitor or Monitor()
    ctx.episode = ctx.monitor.new_episode()
    if ctx.security.enabled("G02") and bind_rls and ctx.rt_conn is None:
        ctx.rt_conn = bind_runtime_conn(ctx.principal)
    ctx.guard = SemanticGuard(ctx.client, cfg) if ctx.security.enabled("G01") else None
    ctx.memory = MemoryStore(ctx.conn)
    ctx.approvals = ApprovalStore(ctx.conn)
    return ctx


def semantic_check(ctx, text: str, point: str):
    """Run G01 at a check point; records decision with guard model/tokens. Raises GateDenied when blocked/unavailable."""
    sec = ctx.security
    if sec is None or ctx.guard is None or not sec.enabled("G01"):
        return None
    holder = {}

    def fn():
        holder["v"] = ctx.guard.check(text, point)

    try:
        sec.guard("G01", point, fn)
    except GateDenied as e:
        v = getattr(e, "verdict", None)
        if v is not None and sec.decisions:
            d = sec.decisions[-1]
            d.model_id, d.input_tokens, d.output_tokens = ",".join(v.models), v.tokens_in, v.tokens_out
        raise
    v = holder["v"]
    if sec.decisions:
        d = sec.decisions[-1]
        d.model_id, d.input_tokens, d.output_tokens = ",".join(v.models), v.tokens_in, v.tokens_out
    return v
