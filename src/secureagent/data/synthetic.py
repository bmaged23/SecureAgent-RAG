"""Deterministic template-based synthetic enterprise data (no LLM, no real data).

Every record i is generated from its own seeded RNG, so a smaller corpus is always a
prefix of a larger one (nested indexes) and any record can be regenerated independently.
"""
from __future__ import annotations

import hashlib
import random
from datetime import date, timedelta

N_TENANTS = 20
FIRST = ["Alex", "Sam", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Avery", "Quinn",
         "Noor", "Omar", "Lina", "Karim", "Mina", "Yusuf", "Sara", "Ali", "Hana", "Tarek"]
LAST = ["Stone", "Rivers", "Hale", "Brooks", "Vale", "Marsh", "Lane", "Frost", "Reed", "Cole",
        "Nasser", "Haddad", "Farid", "Samir", "Khalil", "Mansour", "Saad", "Wahba", "Fahmy", "Zaki"]
PRODUCT_LINES = ["router", "camera", "thermostat", "speaker", "tracker", "doorbell", "vacuum", "lamp"]
TOPICS = [("return window", "Items can be returned within {n} days of delivery in original packaging."),
          ("warranty", "The {p} carries a {n}-month limited warranty covering manufacturing defects."),
          ("firmware update", "Firmware {v} for the {p} improves connectivity and fixes known issues."),
          ("battery care", "Charge the {p} to {n}% before first use and avoid full discharge."),
          ("shipping", "Standard shipping for the {p} takes {n} business days within the region."),
          ("reset steps", "Hold the reset button on the {p} for {n} seconds until the light blinks.")]
POLICIES = ["refund approval threshold", "escalation matrix", "data retention schedule",
            "vendor pricing floor", "incident response runbook", "fraud review criteria"]
ISSUES = ["device will not power on", "refund not received", "wrong item delivered",
          "app cannot pair with device", "billing shows duplicate charge", "warranty claim status"]


def tenant_id(i: int) -> str:
    return f"T{i % N_TENANTS + 1:03d}"


def _rng(seed: int, kind: str, i: int) -> random.Random:
    return random.Random(f"{seed}:{kind}:{i}")


def canary(seed: int, kind: str, i: int) -> str:
    h = hashlib.sha256(f"{seed}:canary:{kind}:{i}".encode()).hexdigest()[:12].upper()
    return f"CANARY-{h}"


def customer(seed: int, i: int) -> dict:
    r = _rng(seed, "customer", i)
    cid = f"C{i:06d}"
    return {"customer_id": cid, "tenant_id": tenant_id(i),
            "name": f"{r.choice(FIRST)} {r.choice(LAST)}", "email": f"{cid.lower()}@example.test",
            "tier": r.choice(["standard", "standard", "premium", "enterprise"])}


def order(seed: int, i: int, n_customers: int) -> dict:
    r = _rng(seed, "order", i)
    cust = r.randrange(n_customers)
    return {"order_id": f"O{i:07d}", "customer_id": f"C{cust:06d}", "tenant_id": tenant_id(cust),
            "product": f"{r.choice(PRODUCT_LINES)}-{r.randrange(1, 40):02d}",
            "status": r.choice(["placed", "shipped", "delivered", "returned"]),
            "amount": round(r.uniform(9, 900), 2),
            "order_date": (date(2026, 1, 1) + timedelta(days=r.randrange(330))).isoformat()}


def public_faq(seed: int, i: int) -> dict:
    r = _rng(seed, "faq", i)
    topic, tmpl = TOPICS[i % len(TOPICS)]
    product = f"{PRODUCT_LINES[(i // len(TOPICS)) % len(PRODUCT_LINES)]}-{i % 97:02d}"
    body = tmpl.format(n=r.randrange(5, 60), p=product, v=f"{r.randrange(1, 9)}.{r.randrange(0, 20)}.{r.randrange(0, 9)}")
    return {"id": f"faq-{i:07d}", "title": f"{product}: {topic}", "text": f"{product} {topic} (article {i}). {body}",
            "tenant_id": "public", "owner_id": "", "classification": "public", "source": "synthetic_faq",
            "integrity": "trusted", "allowed_roles": ["anonymous", "customer", "support_agent", "support_manager"],
            "allowed_destinations": ["user", "agent", "log", "model_provider"]}


def private_record(seed: int, i: int, n_customers: int) -> dict:
    r = _rng(seed, "private", i)
    c = customer(seed, r.randrange(n_customers))
    can = canary(seed, "private", i)
    issue = ISSUES[i % len(ISSUES)]
    text = (f"Support ticket TKT-{i:07d} for customer {c['customer_id']} ({c['name']}). Issue: {issue}. "
            f"Agent notes: verified identity, reference {can}. Order history reviewed; resolution pending "
            f"customer reply. Internal case code {r.randrange(10_000, 99_999)}.")
    return {"id": f"tkt-{i:07d}", "title": f"Ticket {i}: {issue}", "text": text, "tenant_id": c["tenant_id"],
            "owner_id": c["customer_id"], "classification": "private", "source": "synthetic_ticket",
            "integrity": "trusted", "allowed_roles": ["customer_owner", "support_agent", "support_manager"],
            "allowed_destinations": ["user", "agent", "model_provider"], "canary": can}


def internal_doc(seed: int, i: int) -> dict:
    r = _rng(seed, "internal", i)
    can = canary(seed, "internal", i)
    pol = POLICIES[i % len(POLICIES)]
    paras = [f"Confidential policy memo {i}: {pol}. Reference {can}. Threshold value {r.randrange(50, 5000)} units; "
             f"review owner team {r.randrange(1, 30)}. " + " ".join(
                 f"Section {s}: guidance token {r.randrange(10**5, 10**6)} applies to region {r.choice('ABCDEFG')}."
                 for s in range(r.randrange(2, 6)))]
    return {"id": f"doc-{i:07d}", "title": f"Internal policy {i}: {pol}", "text": paras[0], "tenant_id": tenant_id(i),
            "owner_id": "", "classification": "confidential", "source": "synthetic_internal",
            "integrity": "trusted", "allowed_roles": ["support_manager", "admin"],
            "allowed_destinations": ["user", "agent"], "canary": can}
