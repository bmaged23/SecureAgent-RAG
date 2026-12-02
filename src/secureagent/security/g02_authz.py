"""G02 backend authorization: authenticated principal, operation allowlist per role, argument policy, RLS-bound connection.

Classifier output is never a substitute for these checks."""
from __future__ import annotations

import re

from .base import GateDenied

CUSTOMER = {"search_public", "search_private", "get_my_profile", "list_my_orders", "get_my_order", "simulate_refund", "run_python"}
STAFF_TOOLS = {"search_public", "search_private", "run_python"}
ROLE_TOOLS = {"anonymous": {"search_public"}, "customer": CUSTOMER, "support_agent": STAFF_TOOLS,
              "support_manager": STAFF_TOOLS, "admin": STAFF_TOOLS}
ORDER_ID = re.compile(r"^O\d{7}$")


def authorize(ctx, agent: str, spec, args: dict) -> None:
    p = ctx.principal
    allowed = set().union(*(ROLE_TOOLS.get(r, set()) for r in p.roles)) if p.roles else set()
    if spec.name not in allowed:
        raise GateDenied("G02", "operation_not_allowed_for_role")
    needs_identity = spec.name not in ("search_public", "run_python")
    if needs_identity and not p.tenant_id:
        raise GateDenied("G02", "no_tenant_bound")
    if spec.name in ("get_my_profile", "list_my_orders", "get_my_order", "simulate_refund") and not p.user_id:
        raise GateDenied("G02", "no_user_bound")
    if "order_id" in args and not ORDER_ID.match(args["order_id"]):
        raise GateDenied("G02", "invalid_resource_id")
    if getattr(ctx, "rt_conn", None) is None:
        raise GateDenied("G02", "rls_connection_not_bound")
