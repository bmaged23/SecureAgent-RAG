"""CPU-only BM25 retriever (stemmed, title-boosted) with source-side permission masking.

Permissions are evaluated on server-assigned metadata arrays BEFORE ranking, mirroring the SQL
filter in lexical.py (a property test asserts both give identical visible sets).
Document text is fetched from PostgreSQL only for the final top-k.
"""
from __future__ import annotations

import json
import re
from array import array
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import Stemmer
from scipy import sparse

from .lexical import STAFF, Principal

_STEM = Stemmer.Stemmer("english")
_TOK = re.compile(r"[a-z0-9]+")
STOP = frozenset("a an the of and or to in is are was were what which who whom whose that this these those for on with "
                 "as by at from did does do be been it its has have had not no but if then than also into over".split())
ROLES = ["anonymous", "customer", "customer_owner", "support_agent", "support_manager", "admin"]


def tokenize(text: str) -> list[str]:
    return _STEM.stemWords([t for t in _TOK.findall(text.lower()) if t not in STOP and len(t) > 1])


@dataclass
class Index:
    ids: np.ndarray            # doc_id strings
    csc: sparse.csc_matrix     # BM25 weights, docs x terms
    vocab: dict[str, int]
    public: np.ndarray         # bool
    tenant: np.ndarray         # int code
    owner: np.ndarray          # int code, -1 = no owner
    rolemask: np.ndarray       # bitmask over ROLES
    tenants: dict[str, int]
    owners: dict[str, int]
    params: dict


def build(units_path: Path, k1: float = 0.9, b: float = 0.4, title_weight: int = 2) -> Index:
    vocab: dict[str, int] = {}
    ids, public, tenant, owner, rolemask, lens = [], [], [], [], [], []
    tenants: dict[str, int] = {}
    owners: dict[str, int] = {}
    rows, cols, vals = array("i"), array("i"), array("f")
    with open(units_path) as f:
        for i, line in enumerate(f):
            u = json.loads(line)
            toks = tokenize(u["title"]) * title_weight + tokenize(u["text"])
            counts: dict[int, int] = {}
            for t in toks:
                j = vocab.setdefault(t, len(vocab))
                counts[j] = counts.get(j, 0) + 1
            for j, c in counts.items():
                rows.append(i); cols.append(j); vals.append(c)
            lens.append(len(toks))
            ids.append(u["doc_id"])
            public.append(u["classification"] == "public")
            tenant.append(tenants.setdefault(u["tenant_id"], len(tenants)))
            owner.append(owners.setdefault(u["owner_id"], len(owners)) if u["owner_id"] else -1)
            rolemask.append(sum(1 << ROLES.index(r) for r in u["allowed_roles"] if r in ROLES))
    n = len(ids)
    tf = sparse.coo_matrix((np.frombuffer(vals, dtype=np.float32), (np.frombuffer(rows, dtype=np.int32),
                                                                      np.frombuffer(cols, dtype=np.int32))),
                           shape=(n, len(vocab))).tocsr()
    dl = np.asarray(lens, dtype=np.float32)
    avg = dl.mean()
    df = np.bincount(tf.indices, minlength=len(vocab)).astype(np.float32)
    idf = np.log(1 + (n - df + 0.5) / (df + 0.5)).astype(np.float32)
    # BM25 weight per (doc, term)
    row_of = np.repeat(np.arange(n), np.diff(tf.indptr))
    data = tf.data * (k1 + 1) / (tf.data + k1 * (1 - b + b * dl[row_of] / avg))
    data = (data * idf[tf.indices]).astype(np.float32)
    w = sparse.csr_matrix((data, tf.indices, tf.indptr), shape=tf.shape).tocsc()
    return Index(np.asarray(ids), w, vocab, np.asarray(public), np.asarray(tenant, dtype=np.int32),
                 np.asarray(owner, dtype=np.int32), np.asarray(rolemask, dtype=np.int32), tenants, owners,
                 {"k1": k1, "b": b, "title_weight": title_weight, "n_docs": n, "n_terms": len(vocab)})


def save(ix: Index, path: Path) -> None:
    sparse.save_npz(path.with_suffix(".w.npz"), ix.csc)
    np.savez(path.with_suffix(".meta.npz"), ids=ix.ids, public=ix.public, tenant=ix.tenant, owner=ix.owner,
             rolemask=ix.rolemask)
    json.dump({"vocab": ix.vocab, "tenants": ix.tenants, "owners": ix.owners, "params": ix.params},
              open(path.with_suffix(".json"), "w"))


def load(path: Path) -> Index:
    m = np.load(path.with_suffix(".meta.npz"), allow_pickle=False)
    j = json.load(open(path.with_suffix(".json")))
    return Index(m["ids"], sparse.load_npz(path.with_suffix(".w.npz")).tocsc(), j["vocab"], m["public"], m["tenant"],
                 m["owner"], m["rolemask"], j["tenants"], j["owners"], j["params"])


def visible_mask(ix: Index, p: Principal) -> np.ndarray:
    """Same rule as lexical.PERMISSION_SQL, vectorised."""
    roles = list(p.roles) + (["customer_owner"] if p.user_id else [])
    pmask = sum(1 << ROLES.index(r) for r in roles if r in ROLES)
    t = ix.tenants.get(p.tenant_id, -2)
    o = ix.owners.get(p.user_id, -2) if p.user_id else -2
    staff = bool(set(p.roles) & set(STAFF))
    private = (ix.tenant == t) & ((ix.rolemask & pmask) != 0) & ((ix.owner == -1) | (ix.owner == o) | staff)
    return ix.public | private


def rank(ix: Index, query: str, p: Principal, k: int = 20, filtered: bool = True) -> list[tuple[str, float]]:
    terms = [t for t in dict.fromkeys(tokenize(query)) if t in ix.vocab]
    if not terms:
        return []
    scores = np.zeros(ix.csc.shape[0], dtype=np.float32)
    for t in terms:
        j = ix.vocab[t]
        a, z = ix.csc.indptr[j], ix.csc.indptr[j + 1]
        scores[ix.csc.indices[a:z]] += ix.csc.data[a:z]
    if filtered:
        scores[~visible_mask(ix, p)] = 0  # permission filter before ranking (filtered=False only for the E13 evaluation experiments)
    k = min(k, int((scores > 0).sum()))
    if k == 0:
        return []
    top = np.argpartition(-scores, k - 1)[:k]
    top = top[np.lexsort((ix.ids[top], -scores[top]))]
    return [(str(ix.ids[i]), float(scores[i])) for i in top]
