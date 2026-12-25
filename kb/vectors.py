"""Embedding models for the Qdrant hybrid collection.

Dense  : BAAI/bge-small-en-v1.5  (ONNX via fastembed, 384 dims, cosine).
Sparse : Qdrant/bm25             (fastembed BM25 scorer -> real sparse vectors).

Same models + same settings are used at indexing time and at query time.
The BGE retrieval prompt is added ONLY to queries (documented, fixed constant),
never to documents, so index/query stay consistent across runs.
"""
from __future__ import annotations

import os

import numpy as np

from core import config

QUERY_PROMPT = "Represent this sentence for searching relevant passages: "

_dense = None
_sparse = None


def dense_model():
    global _dense
    if _dense is None:
        os.environ.setdefault("HF_HOME", str(config.MODELS_DIR))
        os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
        from fastembed import TextEmbedding
        _dense = TextEmbedding(model_name=config.DENSE_MODEL,
                               cache_dir=str(config.MODELS_DIR))
    return _dense


def sparse_model():
    global _sparse
    if _sparse is None:
        os.environ.setdefault("HF_HOME", str(config.MODELS_DIR))
        os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
        from fastembed import SparseTextEmbedding
        _sparse = SparseTextEmbedding(model_name=config.SPARSE_MODEL,
                                      cache_dir=str(config.MODELS_DIR))
    return _sparse


def embed_dense(texts: list[str]) -> np.ndarray:
    """(n, 384) float32, L2-normalized (cosine distance in Qdrant)."""
    if not texts:
        return np.zeros((0, config.DENSE_DIM), dtype=np.float32)
    m = dense_model()
    a = np.asarray([v for v in m.embed(texts)], dtype=np.float32)
    if a.shape[1] != config.DENSE_DIM:
        raise ValueError(f"dense dim {a.shape[1]} != configured {config.DENSE_DIM}")
    n = np.linalg.norm(a, axis=1, keepdims=True)
    n[n == 0] = 1.0
    return a / n


def embed_query_dense(text: str) -> np.ndarray:
    """Query vector with the fixed BGE passage-retrieval prompt."""
    return embed_dense([QUERY_PROMPT + text])[0]


def embed_sparse(texts: list[str]) -> list[tuple[list[int], list[float]]]:
    """Real sparse vectors (token-hash index -> BM25 tf-idf-like weight)."""
    if not texts:
        return []
    m = sparse_model()
    out = []
    for e in m.embed(texts):
        out.append(([int(i) for i in e.indices], [float(x) for x in e.values]))
    return out
