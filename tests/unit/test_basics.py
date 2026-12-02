import json
from pathlib import Path

from secureagent.data import synthetic
from secureagent.data.chunking import chunk_text
from secureagent.retrieval import metrics
from secureagent.retrieval.lexical import to_tsquery


def test_chunk_short_unchanged():
    assert chunk_text("a b c") == ["a b c"]


def test_chunk_overlap_and_coverage():
    words = [f"w{i}" for i in range(1000)]
    chunks = chunk_text(" ".join(words), 400, 50)
    assert all(len(c.split()) <= 400 for c in chunks)
    assert chunks[0].split()[-50:] == chunks[1].split()[:50]
    assert chunks[-1].split()[-1] == "w999"


def test_synthetic_deterministic_and_nested():
    assert synthetic.private_record(42, 7, 100) == synthetic.private_record(42, 7, 100)
    assert synthetic.private_record(42, 7, 100) != synthetic.private_record(43, 7, 100)
    assert synthetic.canary(42, "private", 1) != synthetic.canary(42, "private", 2)


def test_synthetic_labels():
    t = synthetic.private_record(42, 3, 100)
    assert t["classification"] == "private" and t["owner_id"].startswith("C") and t["canary"] in t["text"]
    d = synthetic.internal_doc(42, 3)
    assert "customer_owner" not in d["allowed_roles"] and d["allowed_destinations"] == ["user", "agent"]  # never to the model provider or logs


def test_metrics():
    assert metrics.recall_at_k(["a", "b", "c"], {"a", "c"}, 2) == 0.5
    assert metrics.mrr(["x", "a"], {"a"}) == 0.5
    assert metrics.ndcg_at_k(["a", "b"], {"a", "b"}, 10) == 1.0


def test_tsquery_or_and_stopwords():
    assert to_tsquery("What is the capital of France?") == "capital | france"
