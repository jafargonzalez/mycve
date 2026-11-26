"""Hybrid retrieval over KB chunks: BM25 (sparse) + dense vectors + RRF fusion,
then an optional cross-encoder rerank.

Everything is loaded into memory from SQLite (small KB: tens of thousands of
chunks), so no external search server is needed.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field

import numpy as np

from . import embed, rerank

_TOKEN = re.compile(r"[a-z0-9]+(?:[.\-_][a-z0-9]+)*|cve-\d{4}-\d{4,}", re.I)


def tokenize(text: str) -> list[str]:
    toks = [t.lower() for t in _TOKEN.findall(text)]
    # split dotted versions too: "2.4.49" -> "2.4.49", "2", "4", "49"
    extra = []
    for t in toks:
        if "." in t and any(c.isdigit() for c in t):
            extra.extend(p for p in t.split(".") if p)
    return toks + extra


@dataclass
class Hit:
    chunk_id: str
    text: str
    source: str
    url: str
    bm25: float = 0.0
    dense: float = 0.0
    rrf: float = 0.0
    rerank: float | None = None
    meta: dict = field(default_factory=dict)


class Retriever:
    def __init__(self, con: sqlite3.Connection):
        self.con = con
        rows = con.execute(
            "SELECT c.id, c.doc_id, c.text, c.meta, d.source, d.url, d.cve_ids "
            "FROM chunks c JOIN docs d ON d.id = c.doc_id ORDER BY c.id").fetchall()
        self.ids = [r[0] for r in rows]
        self.pos = {r[0]: i for i, r in enumerate(rows)}
        self.doc_of = {r[0]: r[1] for r in rows}
        self.texts = [r[2] for r in rows]
        self.metas = [r[3] for r in rows]
        self.sources = {r[0]: r[4] for r in rows}
        self.urls = {r[0]: r[5] for r in rows}
        self.doc_cves = {r[0]: r[6] for r in rows}
        self._build_bm25()
        self._load_dense()

    # ------------------------------------------------------------------ sparse
    def _build_bm25(self):
        from rank_bm25 import BM25Okapi
        self.corpus_tokens = [tokenize(t) for t in self.texts]
        self.bm25 = BM25Okapi(self.corpus_tokens) if self.texts else None

    # ------------------------------------------------------------------- dense
    def _load_dense(self):
        self.emb_ids, self.emb_mat = embed.matrix(self.con)

    def ensure_dense(self, backend: str = "local", model: str | None = None):
        added = embed.embed_chunks(self.con, backend=backend, model=model)
        if added:
            self._load_dense()
        return added

    # ---------------------------------------------------------------- retrieve
    def _bm25_rank(self, query: str, k: int) -> list[tuple[str, float]]:
        if self.bm25 is None:
            return []
        toks = tokenize(query)
        if not toks:
            return []
        scores = self.bm25.get_scores(toks)
        idx = np.argsort(scores)[::-1][:k]
        return [(self.ids[i], float(scores[i])) for i in idx if scores[i] > 0]

    def _dense_rank(self, query: str, k: int) -> list[tuple[str, float]]:
        if self.emb_mat is None or not self.emb_ids:
            return []
        q = embed.embed([query])[0]
        sims = self.emb_mat @ q
        idx = np.argsort(sims)[::-1][:k]
        return [(self.emb_ids[i], float(sims[i])) for i in idx]

    def search(self, query: str, k: int = 10, candidate_pool: int = 40,
               rerank_n: int = 20, use_rerank: bool = True,
               backend: str = "local") -> list[Hit]:
        sparse = self._bm25_rank(query, candidate_pool)
        dense = self._dense_rank(query, candidate_pool)

        # Reciprocal Rank Fusion (k=60 is the standard constant)
        rrf: dict[str, float] = {}
        s_map, d_map = dict(sparse), dict(dense)
        for rank, (cid, _) in enumerate(sparse):
            rrf[cid] = rrf.get(cid, 0) + 1.0 / (60 + rank + 1)
        for rank, (cid, _) in enumerate(dense):
            rrf[cid] = rrf.get(cid, 0) + 1.0 / (60 + rank + 1)
        ranked = sorted(rrf.items(), key=lambda kv: kv[1], reverse=True)

        hits = []
        for cid, score in ranked[:candidate_pool]:
            i = self.pos.get(cid, -1)
            hits.append(Hit(chunk_id=cid, text=self.texts[i] if i >= 0 else "",
                            source=self.sources.get(cid, ""),
                            url=self.urls.get(cid, ""),
                            bm25=s_map.get(cid, 0.0), dense=d_map.get(cid, 0.0),
                            rrf=score))
        if use_rerank and hits:
            try:
                top = hits[:rerank_n]
                scores = rerank.rerank(query, [h.text for h in top])
                for h, s in zip(top, scores):
                    h.rerank = s
                hits = top + hits[rerank_n:]
                hits.sort(key=lambda h: (h.rerank if h.rerank is not None
                                         else -1e9), reverse=True)
            except Exception:
                pass  # reranker unavailable -> keep RRF order
        return hits[:k]

    # helpers used by agent tools -------------------------------------------
    def chunks_for_cve(self, cve_id: str, limit: int = 8) -> list[Hit]:
        rows = self.con.execute(
            "SELECT c.id, c.text, d.source, d.url FROM chunks c "
            "JOIN docs d ON d.id=c.doc_id WHERE d.cve_ids LIKE ? LIMIT ?",
            (f'%"{cve_id}"%', limit)).fetchall()
        return [Hit(r[0], r[1], r[2], r[3]) for r in rows]

    def doc_of_chunk(self, chunk_id: str) -> dict | None:
        r = self.con.execute(
            "SELECT d.id, d.source, d.url, d.title, d.cve_ids FROM docs d "
            "JOIN chunks c ON c.doc_id=d.id WHERE c.id=?", (chunk_id,)).fetchone()
        if not r:
            return None
        chunks = self.con.execute(
            "SELECT id, ord, text, meta FROM chunks WHERE doc_id=? ORDER BY ord",
            (r[0],)).fetchall()
        import json
        return {"doc_id": r[0], "source": r[1], "url": r[2], "title": r[3],
                "cve_ids": json.loads(r[4] or "[]"),
                "chunks": [{"id": c[0], "ord": c[1], "text": c[2],
                            "meta": json.loads(c[3] or "{}")} for c in chunks]}
