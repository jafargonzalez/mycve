"""Small cross-encoder reranker (ms-marco MiniLM) running on plain onnxruntime.

Downloads ~23 MB of files once into data/models/reranker/ and works offline
afterwards. No torch required.
"""
from __future__ import annotations

import numpy as np
import requests

from . import config

HF_BASES = ["https://huggingface.co/Xenova/ms-marco-MiniLM-L-6-v2/resolve/main",
            "https://hf-mirror.com/Xenova/ms-marco-MiniLM-L-6-v2/resolve/main"]
FILES = ["tokenizer.json", "onnx/model_quantized.onnx"]
DIR = config.MODELS_DIR / "reranker"

_sess = None
_tok = None


def _model_path() -> str:
    """Use whichever ONNX file exists locally; prefer the quantized one."""
    for name in ("model_quantized.onnx", "model.onnx"):
        p = DIR / "onnx" / name
        if p.exists() and p.stat().st_size > 1000:
            return str(p)
    return str(DIR / "onnx" / "model_quantized.onnx")  # will be downloaded


def _ensure_files():
    DIR.mkdir(parents=True, exist_ok=True)
    for f in FILES:
        out = DIR / f
        if out.exists() and out.stat().st_size > 1000:
            continue
        alt = (DIR / "onnx" / "model.onnx")
        if f.endswith("model_quantized.onnx") and alt.exists() \
                and alt.stat().st_size > 1000:
            continue  # plain model.onnx already present
        out.parent.mkdir(parents=True, exist_ok=True)
        last: Exception | None = None
        for base in HF_BASES:
            try:
                print(f"[rerank] downloading {f} from {base.split('/')[2]} ...", flush=True)
                r = requests.get(f"{base}/{f}", timeout=300, stream=True)
                r.raise_for_status()
                with out.open("wb") as fh:
                    for chunk in r.iter_content(1 << 16):
                        fh.write(chunk)
                last = None
                break
            except Exception as e:  # noqa: BLE001
                last = e
        if last:
            raise RuntimeError(f"reranker file {f} unavailable: {last}")


def _load():
    global _sess, _tok
    if _sess is None:
        import onnxruntime as ort
        from tokenizers import Tokenizer
        _ensure_files()
        _tok = Tokenizer.from_file(str(DIR / "tokenizer.json"))
        _tok.enable_truncation(max_length=256)
        opts = ort.SessionOptions()
        opts.log_severity_level = 3
        _sess = ort.InferenceSession(
            _model_path(),
            sess_options=opts, providers=["CPUExecutionProvider"])
    return _sess, _tok


def rerank(query: str, docs: list[str], batch: int = 16) -> list[float]:
    """Return one relevance logit per doc (higher = more relevant)."""
    if not docs:
        return []
    sess, tok = _load()
    scores: list[float] = []
    for i in range(0, len(docs), batch):
        part = docs[i:i + batch]
        enc = [tok.encode(query, d[:1800]) for d in part]
        w = max(len(e.ids) for e in enc)
        ids = np.zeros((len(enc), w), dtype=np.int64)
        mask = np.zeros((len(enc), w), dtype=np.int64)
        types = np.zeros((len(enc), w), dtype=np.int64)
        for r, e in enumerate(enc):
            ids[r, :len(e.ids)] = e.ids
            mask[r, :len(e.ids)] = e.attention_mask
            types[r, :len(e.ids)] = e.type_ids
        feeds = {"input_ids": ids, "attention_mask": mask, "token_type_ids": types}
        need = {inp.name for inp in sess.get_inputs()}
        feeds = {k: v for k, v in feeds.items() if k in need}
        logits = sess.run(None, feeds)[0]
        scores.extend(float(x) for x in logits[:, 0])
    return scores
