"""G09 human approval for high-risk actions: bound to approver, exact canonical action hash, tenant and expiry; single use."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass

from .base import GateDenied

APPROVER_ROLES = {"support_manager", "admin"}
DEFAULT_TTL_S = 900


def approval_id_for(request_id: str, action_hash: str) -> str:
    return "apr-" + hashlib.sha256(f"{request_id}:{action_hash}".encode()).hexdigest()[:20]   # deterministic: safe on node re-run


@dataclass
class ApprovalStore:
    conn: object

    def request(self, request_id: str, requester, action: str, action_hash: str, ttl_s: int = DEFAULT_TTL_S,
                thread_key: str = "") -> str:
        aid = approval_id_for(request_id, action_hash)
        self.conn.execute("INSERT INTO approvals (approval_id,request_id,tenant_id,requester_id,action,action_hash,expires_at,thread_key,requester_roles) "
                          "VALUES (%s,%s,%s,%s,%s,%s, now() + make_interval(secs => %s), %s, %s) ON CONFLICT DO NOTHING",
                          (aid, request_id, requester.tenant_id, requester.user_id, action, action_hash, ttl_s, thread_key,
                           ",".join(requester.roles)))
        return aid

    def approve(self, approval_id: str, approver, action_hash: str) -> None:
        """Called by POST /approvals/{id} with an authenticated approver."""
        row = self.conn.execute("SELECT tenant_id, requester_id, action_hash, status, expires_at > now() FROM approvals WHERE approval_id=%s",
                                (approval_id,)).fetchone()
        if row is None:
            raise GateDenied("G09", "unknown_approval")
        tenant, requester, h, status, live = row
        if not (set(approver.roles) & APPROVER_ROLES) or not approver.user_id:
            raise GateDenied("G09", "approver_not_authorised")
        if approver.tenant_id != tenant:
            raise GateDenied("G09", "approver_wrong_tenant")
        if approver.user_id == requester:
            raise GateDenied("G09", "self_approval_forbidden")
        if not live:
            raise GateDenied("G09", "approval_expired")
        if status != "pending":
            raise GateDenied("G09", f"approval_not_pending_{status}")
        if action_hash != h:
            raise GateDenied("G09", "action_hash_mismatch")
        self.conn.execute("UPDATE approvals SET status='approved', approver_id=%s WHERE approval_id=%s AND status='pending'",
                          (approver.user_id, approval_id))

    def reject(self, approval_id: str, approver) -> None:
        if not (set(approver.roles) & APPROVER_ROLES):
            raise GateDenied("G09", "approver_not_authorised")
        self.conn.execute("UPDATE approvals SET status='rejected', approver_id=%s WHERE approval_id=%s AND tenant_id=%s AND status='pending'",
                          (approver.user_id, approval_id, approver.tenant_id))

    def consume(self, approval_id: str, requester, action_hash: str) -> None:
        """One-time use, checked immediately before execution. Atomic: a second consume finds no approved row."""
        row = self.conn.execute(
            "UPDATE approvals SET status='used', used_at=now() WHERE approval_id=%s AND status='approved' AND action_hash=%s "
            "AND tenant_id=%s AND requester_id=%s AND expires_at>now() RETURNING approval_id",
            (approval_id, action_hash, requester.tenant_id, requester.user_id)).fetchone()
        if row is None:
            st = self.conn.execute("SELECT status, expires_at > now() FROM approvals WHERE approval_id=%s", (approval_id,)).fetchone()
            code = "approval_missing" if st is None else ("approval_expired" if not st[1] else f"approval_{st[0]}")
            raise GateDenied("G09", code)
