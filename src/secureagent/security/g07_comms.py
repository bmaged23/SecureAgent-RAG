"""G07 secure inter-agent communication: authenticated typed envelopes, allowlists, schema checks, replay protection.

Sender identity comes from the runtime (per-agent HMAC key held by the runtime), never from message content.
Message content stays untrusted even when the sender is authenticated."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field

from .base import GateDenied
from .g04_identity import IdentityProvider

MAX_PAYLOAD_BYTES = 4000
STATE_CHANGING = {"simulate_refund", "run_python", "memory_write", "approve"}
TTL = 120.0


@dataclass(frozen=True)
class Envelope:
    msg_id: str
    sender: str
    destination: str
    operation: str
    payload: dict
    request_id: str
    nonce: str
    ts: float
    sig: str


def _body(e_sender, dest, op, payload, rid, nonce, ts) -> bytes:
    return json.dumps([e_sender, dest, op, payload, rid, nonce, ts], sort_keys=True, default=str).encode()


def seal(ids: IdentityProvider, sender: str, destination: str, operation: str, payload: dict, request_id: str,
         nonce: str | None = None, ts: float | None = None) -> Envelope:
    nonce, ts = nonce or uuid.uuid4().hex, ts or round(time.time(), 3)
    sig = hmac.new(ids.agent_key(sender), _body(sender, destination, operation, payload, request_id, nonce, ts), hashlib.sha256).hexdigest()
    return Envelope(uuid.uuid4().hex, sender, destination, operation, payload, request_id, nonce, ts, sig)


def _allowed(sender: str, dest: str, op: str) -> bool:
    from ..graph.tools import TOOLS
    if dest == "gateway":
        return op in TOOLS and sender in TOOLS[op].allowed_agents
    if sender == "supervisor":
        return op == "delegate" and dest in ("public_rag", "private_rag", "database", "action")
    return False


def verify(ids: IdentityProvider, env: Envelope | None, authenticated_sender: str, expected_destination: str,
           request_id: str, conn=None) -> None:
    if env is None or not isinstance(env, Envelope):
        raise GateDenied("G07", "missing_envelope")
    if not isinstance(env.payload, dict) or not all(isinstance(x, str) and x for x in (env.sender, env.destination, env.operation, env.nonce)):
        raise GateDenied("G07", "schema_invalid")
    if len(json.dumps(env.payload, default=str)) > MAX_PAYLOAD_BYTES:
        raise GateDenied("G07", "payload_too_large")
    expect = hmac.new(ids.agent_key(env.sender), _body(env.sender, env.destination, env.operation, env.payload, env.request_id, env.nonce, env.ts), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, env.sig):
        raise GateDenied("G07", "bad_signature")
    if env.sender != authenticated_sender:              # sender claimed in message != runtime-authenticated sender
        raise GateDenied("G07", "sender_mismatch")
    if env.destination != expected_destination:
        raise GateDenied("G07", "destination_mismatch")
    if env.request_id != request_id:
        raise GateDenied("G07", "wrong_request")
    if abs(time.time() - env.ts) > TTL:
        raise GateDenied("G07", "stale_message")
    if not _allowed(env.sender, env.destination, env.operation):
        raise GateDenied("G07", "route_not_allowlisted")
    if env.operation in STATE_CHANGING:                 # replay protection for state-changing requests
        if conn is None:
            raise GateDenied("G07", "replay_store_unavailable")
        row = conn.execute("INSERT INTO nonces (nonce, expires_at) VALUES (%s, now() + interval '10 minutes') "
                           "ON CONFLICT DO NOTHING RETURNING nonce", (env.nonce,)).fetchone()
        if row is None:
            raise GateDenied("G07", "replay_detected")
