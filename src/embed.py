"""Embeddings with two interchangeable backends.

- local : MiniLM-L6-v2 via fastembed (ONNX, offline, files under data/models)
- api   : embeddinggemma on the internal OpenAI-compatible server

The active backend is chosen in settings.json (editable from the UI).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3

import numpy as np
import requests

from . import config

_local_model = None


def _local():
    global _local_model
    if _local_model is None:
        import os
        os.environ.setdefault("HF_HOME", str(config.MODELS_DIR))
        os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
        from fastembed import TextEmbedding
        _local_model = TextEmbedding(
            model_name="sentence-transformers/all-MiniLM-L6-v2",
            cache_dir=str(config.MODELS_DIR))
    return _local_model


def _api(texts: list[str], model: str) -> np.ndarray:
    url = config.EMB_URL.rstrip("/")
    headers = {"Content-Type": "application/json"}
    if config.EMB_KEY:
        headers["Authorization"] = f"Bearer {config.EMB_KEY}"
    out = []
    for i in range(0, len(texts), 32):
        batch = texts[i:i + 32]
        r = requests.post(f"{url}/embeddings", headers=headers, timeout=120,
                          json={"model": model, "input": batch,
                                "encoding_format": "float"})
        r.raise_for_status()
        data = sorted(r.json()["data"], key=lambda d: d["index"])
        out.extend(d["embedding"] for d in data)
    a = np.asarray(out, dtype=np.float32)
    return _normalize(a)


def _normalize(a: np.ndarray) -> np.ndarray:
    n = np.linalg.norm(a, axis=1, keepdims=True)
    n[n == 0] = 1.0
    return a / n


def embed(texts: list[str], backend: str = "local",
          model: str | None = None) -> np.ndarray:
    """Return an (n, dim) float32 array of L2-normalized vectors."""
    if not texts:
        return np.zeros((0, 1), dtype=np.float32)
    if backend == "api":
        return _api(texts, model or config.EMB_MODEL)
    m = _local()
    a = np.asarray(list(m.embed(texts)), dtype=np.float32)
    return _normalize(a)


# ---------------------------------------------------------------- vector store
def embed_chunks(con: sqlite3.Connection, backend: str = "local",
                 model: str | None = None, batch: int = 64,
                 progress=None) -> int:
    """Embed every chunk missing from the `emb` table. Returns count added."""
    have = {r[0] for r in con.execute("SELECT chunk_id FROM emb")}
    rows = [(cid, txt) for cid, txt in
            con.execute("SELECT id, text FROM chunks ORDER BY id")
            if cid not in have]
    if not rows:
        return 0
    dim = None
    added = 0
    for i in range(0, len(rows), batch):
        part = rows[i:i + batch]
        vecs = embed([t for _, t in part], backend=backend, model=model)
        dim = vecs.shape[1]
        for (cid, _), v in zip(part, vecs):
            con.execute("INSERT OR REPLACE INTO emb(chunk_id,dim,vec) VALUES(?,?,?)",
                        (cid, int(v.shape[0]), v.tobytes()))
            added += 1
        con.commit()
        if progress:
            progress(added, len(rows))
    kb_meta = {"embed_backend": backend, "embed_model": model or "MiniLM-L6-v2",
               "embed_dim": dim}
    for k, v in kb_meta.items():
        con.execute("INSERT INTO meta(k,v) VALUES(?,?) "
                    "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    (k, json.dumps(v)))
    con.commit()
    return added


def matrix(con: sqlite3.Connection) -> tuple[list[str], np.ndarray | None]:
    """All stored vectors as one matrix (rows aligned with returned ids)."""
    rows = con.execute("SELECT chunk_id, vec, dim FROM emb").fetchall()
    if not rows:
        return [], None
    dim = rows[0][2]
    ids = [r[0] for r in rows]
    m = np.stack([np.frombuffer(r[1], dtype=np.float32) for r in rows])
    if m.shape[1] != dim:                      # mixed backends -> rebuild
        return [], None
    return ids, m


def cache_key(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()
