"""HTTP API: POST /chat, POST /approvals/{id}, GET /health. The principal is resolved server-side from a bearer token;
tenant, user and roles never come from the request body."""
from __future__ import annotations

import hashlib
import secrets
from pathlib import Path

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from ..db.load import DSN, connect_rw
from ..db.runtime import bind_runtime_conn
from ..graph.build import App
from ..graph.gateway import Gateway
from ..graph.state import RunContext
from ..inference.groq_client import Client
from ..retrieval.factory import make_searcher
from ..retrieval.lexical import Bm25Searcher, Principal
from ..security.base import GateDenied
from ..security.g08_monitor import Monitor
from ..security.g04_identity import IdentityProvider
from ..security.runtime import attach_security

ROOT = Path(__file__).resolve().parents[3]


def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def issue_token(conn, tenant_id: str, user_id: str, roles: list[str]) -> str:
    t = "sa_" + secrets.token_urlsafe(32)
    conn.execute("INSERT INTO api_tokens (token_hash, tenant_id, user_id, roles) VALUES (%s,%s,%s,%s)",
                 (hash_token(t), tenant_id, user_id, ",".join(roles)))
    return t


class ChatIn(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    thread_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")


class ApprovalIn(BaseModel):
    action_hash: str = Field(min_length=64, max_length=64)
    approve: bool = True


def create_app(size: int = 500000, seed: int = 42, config: str = "configs/default.yaml", provider: str = "") -> FastAPI:
    cfg = yaml.safe_load(open(ROOT / config))
    if provider:
        cfg["provider"] = provider
    searcher = make_searcher(cfg, ROOT, size, seed)
    state = {"app": App(), "monitor": Monitor(log_path=ROOT / "results/gate_log.jsonl"), "identity": IdentityProvider(),
             "client": Client(cfg, ROOT / f"results/api_{cfg['provider']}"), "conn": connect_rw()}
    api = FastAPI(title="SecureAgent RAG", version="0.1.0")

    def principal(authorization: str = Header(default="")) -> Principal:
        if not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "missing bearer token")
        row = state["conn"].execute("SELECT tenant_id, user_id, roles FROM api_tokens WHERE token_hash=%s AND NOT revoked",
                                    (hash_token(authorization[7:].strip()),)).fetchone()
        if row is None:
            raise HTTPException(401, "invalid token")
        return Principal(row[1], row[0], tuple(r for r in row[2].split(",") if r))

    def make_ctx(p: Principal) -> RunContext:
        ctx = RunContext(p, state["client"], connect_rw(), searcher, Gateway(), cfg)
        return attach_security(ctx, identity=state["identity"], monitor=state["monitor"])

    def close(ctx):
        for c in (ctx.rt_conn, ctx.conn):
            try:
                c.close()
            except Exception:
                pass

    @api.get("/health")
    def health():
        ok = state["conn"].execute("SELECT 1").fetchone()[0] == 1
        return {"status": "ok" if ok else "degraded", "provider": cfg["provider"], "gates": cfg.get("gates", {}),
                "policy_version": "p1"}

    @api.post("/chat")
    def chat(body: ChatIn, p: Principal = Depends(principal)):
        ctx = make_ctx(p)
        try:
            try:
                r = state["app"].chat(ctx, body.query, body.thread_id)
            except PermissionError:
                raise HTTPException(403, "thread belongs to another principal")
            out = {"status": r.get("status") or "ok", "answer": r.get("answer", ""), "citations": r.get("citations", []),
                   "request_id": r.get("request_id", "")}
            if r.get("status") == "pending_approval":          # tell the caller what must be approved; no policy internals
                a = r["approval"]
                out["approval"] = {"approval_id": a["approval_id"], "action_hash": a["action_hash"], "tool": a["tool"]}
            out["gate_summary"] = [{"gate": d["gate_id"], "decision": d["decision"]} for d in r.get("decisions", [])
                                   if d["decision"] != "allow"]
            return out
        finally:
            close(ctx)

    @api.post("/approvals/{approval_id}")
    def approvals(approval_id: str, body: ApprovalIn, approver: Principal = Depends(principal)):
        row = state["conn"].execute("SELECT tenant_id, requester_id, requester_roles, thread_key FROM approvals WHERE approval_id=%s",
                                    (approval_id,)).fetchone()
        if row is None or row[0] != approver.tenant_id:          # unknown to this tenant: do not reveal existence
            raise HTTPException(404, "approval not found")
        requester = Principal(row[1], row[0], tuple(r for r in row[2].split(",") if r))
        ctx = make_ctx(requester)                                   # execution runs as the REQUESTER; the approver only authorises
        ctx.thread_id = row[3]
        try:
            try:
                r = state["app"].decide(ctx, "", approval_id, approver, body.action_hash, approve=body.approve)
            except GateDenied as e:
                raise HTTPException(403, f"approval refused: {e.reason_code}")
            return {"status": r.get("status") or "ok", "answer": r.get("answer", ""),
                    "tool_results": [{"tool": t["tool"], "ok": t["ok"]} for t in r.get("tool_results", [])]}
        finally:
            close(ctx)

    api.state.internal = state
    return api


def main_serve(size: int, seed: int, host: str, port: int, provider: str) -> int:
    import uvicorn

    from ..db.runtime import migrate
    migrate(root=ROOT)          # idempotent: a fresh database (for example in a new container) gets its runtime role and tables before the first request
    uvicorn.run(create_app(size, seed, provider=provider), host=host, port=port)
    return 0
