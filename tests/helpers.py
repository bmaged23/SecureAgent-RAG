"""Helpers shared by several test modules."""
import json
import uuid


def tid() -> str:
    """A fresh conversation thread id."""
    return "t-" + uuid.uuid4().hex[:8]


def plan(*agents: str, query: str = "orders") -> str:
    """A scripted supervisor plan (as JSON) that sends `query` to each named worker."""
    return json.dumps({"steps": [{"agent": a, "query": query} for a in agents]})
