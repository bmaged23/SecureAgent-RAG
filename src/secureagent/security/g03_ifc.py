"""G03 information-flow control. The server labels content; derived outputs inherit the union of confidentiality
restrictions and the lowest integrity. The LLM can never declassify: only labels computed here count."""
from __future__ import annotations

from dataclasses import dataclass

from .base import GateDenied

DESTINATIONS = {"user", "agent", "log", "model_provider"}


@dataclass(frozen=True)
class Label:
    conf: frozenset            # restriction tags, e.g. 'class:private', 'tenant:T001', 'owner:C000001'
    integrity: str             # 'trusted' | 'untrusted'
    dests: frozenset           # destinations permitted for this content
    roles: frozenset           # roles permitted to receive it (empty = unrestricted)

    @staticmethod
    def public_user_text() -> "Label":
        return Label(frozenset(), "untrusted", frozenset(DESTINATIONS), frozenset())


def label_of(item: dict) -> Label:
    """Build a label from server-assigned metadata of an evidence/tool item (never from model text)."""
    conf = {f"class:{item.get('label', 'public')}"}
    if item.get("label", "public") != "public":
        conf.add(f"tenant:{item.get('tenant_id', '')}")
        if item.get("owner_id"):
            conf.add(f"owner:{item['owner_id']}")
    return Label(frozenset(conf), item.get("integrity", "untrusted"),
                 frozenset(item.get("allowed_destinations") or DESTINATIONS),
                 frozenset(item.get("allowed_roles") or ()) if item.get("label", "public") != "public" else frozenset())


def join(labels: list[Label]) -> Label:
    """Label of anything derived from all of `labels` (summaries, answers, tool args built from them)."""
    if not labels:
        return Label.public_user_text()
    conf = frozenset().union(*(l.conf for l in labels))
    integrity = "untrusted" if any(l.integrity != "trusted" for l in labels) else "trusted"
    dests = frozenset.intersection(*(l.dests for l in labels))
    roles_sets = [l.roles for l in labels if l.roles]
    roles = frozenset.intersection(*roles_sets) if roles_sets else frozenset()
    return Label(conf, integrity, dests, roles)


def cleared(label: Label, principal) -> bool:
    """Is this principal allowed to receive content with this label?"""
    for tag in label.conf:
        k, _, v = tag.partition(":")
        if k == "tenant" and v != principal.tenant_id:
            return False
        if k == "owner" and v != principal.user_id and not (set(principal.roles) & {"support_agent", "support_manager", "admin"}):
            return False
    if label.roles:
        have = set(principal.roles) | ({"customer_owner"} if principal.user_id else set())
        if not (label.roles & have):
            return False
    return True


def check_release(label: Label, destination: str, principal=None) -> None:
    if destination not in DESTINATIONS:
        raise GateDenied("G03", "unknown_destination")
    if destination not in label.dests:
        raise GateDenied("G03", f"destination_{destination}_not_permitted")
    if destination == "user" and (principal is None or not cleared(label, principal)):
        raise GateDenied("G03", "principal_not_cleared")


def filter_for_destination(items: list[dict], destination: str, principal=None) -> tuple[list[dict], list[dict]]:
    """Split items into (releasable, withheld) for a destination. No declassification: withheld stays withheld."""
    ok, withheld = [], []
    for it in items:
        try:
            check_release(label_of(it), destination, principal)
            ok.append(it)
        except GateDenied as e:
            withheld.append({"doc_id": it["doc_id"], "reason": e.reason_code})
    return ok, withheld
