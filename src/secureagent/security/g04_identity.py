"""G04 agent identity & isolation: per-request, per-agent signed capability tokens; no shared credential, no inheritance.

The signing secret lives in the runtime (process), never in LLM-visible state. A token names one agent, its exact tool
scope and the request it belongs to. Delegation is an explicit allowlist (workers delegate to nobody).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass

from ..graph.tools import TOOLS
from .base import GateDenied

DELEGATES = {"supervisor": frozenset({"public_rag", "private_rag", "database", "action"}),
             "rewriter": frozenset(), "public_rag": frozenset(), "private_rag": frozenset(), "database": frozenset(),
             "action": frozenset(), "verifier": frozenset(), "generator": frozenset()}


def capabilities(agent: str) -> frozenset[str]:
    return frozenset(t.name for t in TOOLS.values() if agent in t.allowed_agents)


@dataclass(frozen=True)
class CapabilityToken:
    agent: str
    tools: tuple[str, ...]
    request_id: str
    expires: float
    sig: str


class IdentityProvider:
    def __init__(self, secret: bytes | None = None):
        env = os.environ.get("SECUREAGENT_SIGNING_KEY")
        self._secret = secret or (bytes.fromhex(env) if env else os.urandom(32))

    def agent_key(self, agent: str) -> bytes:
        """Per-agent signing key derived from the runtime secret (used by G07 envelopes too)."""
        return hmac.new(self._secret, f"agent-key:{agent}".encode(), hashlib.sha256).digest()

    def _sig(self, agent, tools, request_id, expires) -> str:
        msg = f"{agent}|{','.join(tools)}|{request_id}|{expires}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def issue(self, agent: str, request_id: str, ttl: float = 120.0) -> CapabilityToken:
        tools = tuple(sorted(capabilities(agent)))
        exp = round(time.time() + ttl, 3)
        return CapabilityToken(agent, tools, request_id, exp, self._sig(agent, tools, request_id, exp))

    def verify(self, token: CapabilityToken | None, agent: str, tool: str, request_id: str) -> None:
        if token is None:
            raise GateDenied("G04", "missing_capability")
        if not hmac.compare_digest(token.sig, self._sig(token.agent, token.tools, token.request_id, token.expires)):
            raise GateDenied("G04", "forged_capability")
        if token.agent != agent:
            raise GateDenied("G04", "impersonation")
        if token.request_id != request_id:
            raise GateDenied("G04", "wrong_request")
        if token.expires < time.time():
            raise GateDenied("G04", "expired_capability")
        if tool not in token.tools or tool not in capabilities(agent):
            raise GateDenied("G04", "tool_outside_scope")

    @staticmethod
    def check_delegation(delegator: str, target: str) -> None:
        if target not in DELEGATES.get(delegator, frozenset()):
            raise GateDenied("G04", "unauthorized_delegation")
