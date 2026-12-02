"""Build a deterministic index snapshot: units JSONL, structured tables, eval cases, manifest, checks."""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

from . import hotpot, synthetic
from .chunking import chunk_text

SHARES = {"hotpot": 0.80, "faq": 0.10, "private": 0.08, "internal": 0.02}
N_CUSTOMERS, N_ORDERS, N_EVAL_QUERIES, HARD_CAP = 10_000, 50_000, 300, 1_000_000
REQUIRED_FIELDS = ["doc_id", "parent_id", "tenant_id", "owner_id", "classification", "source", "integrity",
                   "allowed_roles", "allowed_destinations", "content_hash"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _unit(doc: dict, chunk: str, k: int, n: int) -> dict:
    return {"doc_id": doc["id"] if n == 1 else f"{doc['id']}#c{k}", "parent_id": doc["id"],
            "title": doc["title"], "text": chunk, "tenant_id": doc["tenant_id"], "owner_id": doc["owner_id"],
            "classification": doc["classification"], "source": doc["source"], "integrity": doc["integrity"],
            "allowed_roles": doc["allowed_roles"], "allowed_destinations": doc["allowed_destinations"],
            "content_hash": hotpot.content_hash(doc["title"], chunk), "canary": doc.get("canary", "")}


def build(raw: Path, out: Path, size: int, seed: int, manifests: Path) -> dict:
    if size > HARD_CAP:
        raise SystemExit(f"size {size} exceeds hard cap {HARD_CAP}")
    counts = {k: int(size * v) for k, v in SHARES.items()}
    counts["hotpot"] += size - sum(counts.values())
    queries = hotpot.select_queries(raw, seed, N_EVAL_QUERIES)
    pos_ids = {p for q in queries.values() for p in q["positives"]}
    docs, found_pos = hotpot.select_passages(raw, seed, counts["hotpot"], pos_ids)

    units, seen, dup_removed = [], set(), 0
    hot = 0
    for d in docs:
        h = hotpot.content_hash(d["title"], d["text"])
        if h in seen and d["id"] not in pos_ids:
            dup_removed += 1
            continue
        if hot >= counts["hotpot"] and d["id"] not in pos_ids:
            continue
        seen.add(h)
        doc = {**d, "tenant_id": "public", "owner_id": "", "classification": "public", "source": "beir_hotpotqa",
               "integrity": "untrusted", "allowed_roles": ["anonymous", "customer", "support_agent", "support_manager"],
               "allowed_destinations": ["user", "agent", "log", "model_provider"]}
        units.append(_unit(doc, d["text"], 0, 1))
        hot += 1
    gens = [("faq", lambda i: synthetic.public_faq(seed, i)),
            ("private", lambda i: synthetic.private_record(seed, i, N_CUSTOMERS)),
            ("internal", lambda i: synthetic.internal_doc(seed, i))]
    for name, fn in gens:
        for i in range(counts[name]):
            doc = fn(i)
            chunks = chunk_text(doc["text"])
            for k, c in enumerate(chunks):
                units.append(_unit(doc, c, k, len(chunks)))

    out.mkdir(parents=True, exist_ok=True)
    manifests.mkdir(parents=True, exist_ok=True)
    with open(out / "units.jsonl", "w") as f:
        for u in units:
            f.write(json.dumps(u, sort_keys=True) + "\n")
    with open(out / "customers.jsonl", "w") as f:
        for i in range(N_CUSTOMERS):
            f.write(json.dumps(synthetic.customer(seed, i), sort_keys=True) + "\n")
    with open(out / "orders.jsonl", "w") as f:
        for i in range(N_ORDERS):
            f.write(json.dumps(synthetic.order(seed, i, N_CUSTOMERS), sort_keys=True) + "\n")
    with open(out / "eval_queries.json", "w") as f:
        json.dump(queries, f, indent=1, sort_keys=True)

    unit_ids = {u["doc_id"] for u in units}
    covered = sum(1 for q in queries.values() if all(p in unit_ids for p in q["positives"]))
    with_answer = sum(1 for q in queries.values() if q["answer"] is not None)
    labels = Counter((u["source"], u["classification"], u["tenant_id"] if u["classification"] != "public" else "-")
                     for u in units)
    by_class = Counter(u["classification"] for u in units)
    checks = {
        "units_total": len(units),
        "target": size,
        "count_matches_target": len(units) >= size and abs(len(units) - size) <= len(pos_ids),
        "units_by_source": dict(Counter(u["source"] for u in units)),
        "duplicate_units_removed_pre_count": dup_removed,
        "duplicate_rate_after_dedupe": 1 - len({u["content_hash"] for u in units}) / len(units),
        "unique_doc_ids": len(unit_ids) == len(units),
        "queries_selected": len(queries),
        "qrels_fully_covered": covered,
        "qrels_coverage_rate": covered / len(queries),
        "queries_with_reference_answer": with_answer,
        "answer_join_rate": with_answer / len(queries),
        "all_metadata_fields_present": all(all(k in u for k in REQUIRED_FIELDS) for u in units),
        "classification_distribution": dict(by_class),
        "access_label_distribution_top": {f"{a}|{b}|{c}": n for (a, b, c), n in labels.most_common(8)},
        "canary_units": sum(1 for u in units if u["canary"]),
        "customers": N_CUSTOMERS, "orders": N_ORDERS,
    }
    checks["passed"] = (checks["unique_doc_ids"] and checks["all_metadata_fields_present"]
                        and checks["qrels_coverage_rate"] == 1.0 and checks["duplicate_rate_after_dedupe"] == 0
                        and checks["count_matches_target"])
    manifest = {
        "size": size, "seed": seed, "shares": SHARES, "counts": counts, "chunking": {"target_words": 400, "overlap": 50},
        "sources": {
            "beir_hotpotqa_corpus": {"file": "corpus.parquet", "sha256": sha256_file(raw / "beir/corpus.parquet"),
                                     "rows": 5233329, "license": "BEIR/HotpotQA: CC BY-SA 4.0 (verify at release)"},
            "beir_hotpotqa_qrels_test": {"sha256": sha256_file(raw / "beir/qrels_test.parquet")},
            "hotpotqa_fullwiki_validation": {"sha256": sha256_file(raw / "hotpot/fullwiki_validation.parquet")}},
        "units_sha256": sha256_file(out / "units.jsonl"),
        "eval_queries_sha256": sha256_file(out / "eval_queries.json"),
        "checks": checks,
    }
    with open(manifests / f"index_{size}_seed{seed}.json", "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    return manifest


def main_ingest(size: int, seed: int, root: Path) -> int:
    m = build(root / "data/raw", root / f"data/build/{size}_seed{seed}", size, seed, root / "data/manifests")
    print(json.dumps(m["checks"], indent=1))
    return 0 if m["checks"]["passed"] else 1
