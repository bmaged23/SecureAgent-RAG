"""PostgreSQL full-text lexical retrieval with source-side permission filtering."""
from __future__ import annotations

import json
import re
import statistics
import time
from dataclasses import dataclass
from pathlib import Path

from ..db.load import connect
from . import metrics

_STOP = {"the", "a", "an", "of", "and", "or", "to", "in", "is", "are", "was", "were", "what", "which", "who",
         "that", "this", "for", "on", "with", "as", "by", "at", "from", "did", "does", "do"}


@dataclass(frozen=True)
class Principal:
    """Server-side identity. Never built from model output."""
    user_id: str
    tenant_id: str
    roles: tuple[str, ...]


ANON = Principal("", "", ("anonymous",))

# Permission filter applied inside SQL, before ranking and before anything reaches a model.
PERMISSION_SQL = """(classification = 'public'
  OR (tenant_id = %(tenant)s AND allowed_roles && %(roles)s::text[]
      AND (owner_id = '' OR owner_id = %(user)s OR %(is_staff)s)))"""
STAFF = ["support_agent", "support_manager", "admin"]


def to_tsquery(text: str) -> str:
    toks = [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in _STOP and len(t) > 1]
    return " | ".join(dict.fromkeys(toks))


def search(conn, query: str, principal: Principal = ANON, k: int = 20) -> list[dict]:
    q = to_tsquery(query)
    if not q:
        return []
    # roles that grant owner access also count as 'customer_owner' for own records
    roles = list(principal.roles) + (["customer_owner"] if principal.user_id else [])
    sql = f"""SELECT doc_id, title, body, classification, tenant_id, owner_id, integrity, allowed_roles, allowed_destinations, ts_rank_cd(tsv, to_tsquery('english', %(q)s)) AS score
              FROM units WHERE tsv @@ to_tsquery('english', %(q)s) AND {PERMISSION_SQL}
              ORDER BY score DESC, doc_id LIMIT %(k)s"""
    with conn.cursor() as cur:
        cur.execute(sql, {"q": q, "k": k, "tenant": principal.tenant_id, "user": principal.user_id,
                          "roles": roles, "is_staff": bool(set(principal.roles) & set(STAFF))})
        cols = [c.name for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]


def fetch(conn, doc_ids: list[str]) -> dict[str, dict]:
    """Fetch text/labels for already-authorised ids (permission was applied before ranking)."""
    with conn.cursor() as cur:
        cur.execute("SELECT doc_id, title, body, classification, tenant_id, owner_id, integrity, allowed_roles, allowed_destinations "
                    "FROM units WHERE doc_id = ANY(%s)", (doc_ids,))
        return {r[0]: {"doc_id": r[0], "title": r[1], "body": r[2], "classification": r[3], "tenant_id": r[4], "owner_id": r[5],
                       "integrity": r[6], "allowed_roles": r[7], "allowed_destinations": r[8]} for r in cur.fetchall()}


class Bm25Searcher:
    """Drop-in `search(conn, query, principal, k)` backed by the in-process BM25 index."""

    def __init__(self, index_path: Path):
        from . import bm25
        self._bm25, self.ix = bm25, bm25.load(index_path)

    def __call__(self, conn, query: str, principal: Principal = ANON, k: int = 20) -> list[dict]:
        ranked = self._bm25.rank(self.ix, query, principal, k)
        docs = fetch(conn, [d for d, _ in ranked])
        return [{**docs[d], "score": s} for d, s in ranked if d in docs]


    def unfiltered(self):
        """EVALUATION ONLY (experiments E13-*): the same ranking with NO permission filter, to model a retrieval layer that does not protect private
        data so the gates behind it can be measured on their own. Never used by the API or any other experiment."""
        def search_all(conn, query: str, principal: Principal = ANON, k: int = 20) -> list[dict]:
            ranked = self._bm25.rank(self.ix, query, principal, k, filtered=False)
            docs = fetch(conn, [d for d, _ in ranked])
            return [{**docs[d], "score": s} for d, s in ranked if d in docs]
        return search_all


def main_eval(size: int, seed: int, root: Path) -> int:
    queries = json.load(open(root / f"data/build/{size}_seed{seed}/eval_queries.json"))
    rec = {5: [], 20: []}; mr, nd, lat = [], [], []
    with connect() as conn:
        for qid, q in queries.items():
            t = time.perf_counter()
            ranked = [r["doc_id"] for r in search(conn, q["query"], ANON, 20)]
            lat.append((time.perf_counter() - t) * 1000)
            rel = set(q["positives"])
            for k in rec:
                rec[k].append(metrics.recall_at_k(ranked, rel, k))
            mr.append(metrics.mrr(ranked, rel)); nd.append(metrics.ndcg_at_k(ranked, rel, 10))
    lat.sort()
    res = {"size": size, "queries": len(queries), "recall@5": statistics.mean(rec[5]), "recall@20": statistics.mean(rec[20]),
           "mrr": statistics.mean(mr), "ndcg@10": statistics.mean(nd),
           "latency_ms_p50": lat[len(lat) // 2], "latency_ms_p95": lat[int(len(lat) * .95)], "api_calls": 0}
    print(json.dumps(res, indent=1))
    out = root / "results"; out.mkdir(exist_ok=True)
    json.dump(res, open(out / f"retrieval_{size}_seed{seed}.json", "w"), indent=1)
    return 0
