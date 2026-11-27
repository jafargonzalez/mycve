"""Central configuration: service endpoints, paths, product domain."""
from __future__ import annotations

import os
import pathlib

from dotenv import load_dotenv

ROOT = pathlib.Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def engine_mode() -> str:
    """'general'  - honest generic engine: recognize product+version, match
                    version ranges, evaluate Ubuntu backports, apply
                    observations, rank by verdict+CVSS. Contains NO per-
                    scenario calibration: no derived-gate bonus, no KEV bump,
                    no advisory-rule preconditions. This is the starting
                    point the LLM must FIX and complete.
       'tuned'    - the full calibrated engine (kept for the ablation table).
    Chosen via env var engine_mode (live read, so one shell can flip it)."""
    return (os.getenv("engine_mode") or "tuned").strip().lower()

# ---- LLM (OpenAI-compatible gateway) --------------------------------------
LLM_URL = os.getenv("llm_url", "http://172.16.22.60:20128/v1").rstrip("/")
LLM_KEY = os.getenv("api_key", "")
LLM_MODEL = os.getenv("llm_model", "noor-agents-priority")

# ---- Embeddings (separate vLLM server) -------------------------------------
EMB_URL = os.getenv("emb_url", "http://172.16.22.60:5044/v1").rstrip("/")
EMB_KEY = os.getenv("emb_key", "")
EMB_MODEL = os.getenv("emb_model", "google/embeddinggemma-300m")
EMB_DIM = int(os.getenv("emb_dim", "768"))

# ---- Paths ------------------------------------------------------------------
DATA_DIR = pathlib.Path(os.getenv("data_dir", str(ROOT / "data")))
RAW_DIR = DATA_DIR / "raw"
KB_PATH = DATA_DIR / "kb.sqlite3"
EMB_CACHE_DIR = DATA_DIR / "embed_cache"
MODELS_DIR = DATA_DIR / "models"
DATASET_DIR = DATA_DIR / "vulnerability_dataset"

# ---- Qdrant (hybrid dense+sparse vector database) ---------------------------
QDRANT_DIR = pathlib.Path(os.getenv("qdrant_dir", str(DATA_DIR / "qdrant")))
QDRANT_URL = os.getenv("qdrant_url", "")          # empty -> local embedded mode
QDRANT_API_KEY = os.getenv("qdrant_api_key", "")
QDRANT_COLLECTION = os.getenv("qdrant_collection", "vulnerabilities_v1")
DENSE_MODEL = os.getenv("dense_model", "BAAI/bge-small-en-v1.5")
DENSE_DIM = int(os.getenv("dense_dim", "384"))
SPARSE_MODEL = os.getenv("sparse_model", "Qdrant/bm25")
EMBED_VERSION = os.getenv("embed_version", "bge-small-en-v1.5+Qdrant-bm25+v1")
INGEST_BATCH = int(os.getenv("ingest_batch", "64"))
INGEST_FAILURES = DATA_DIR / "ingest_failures.jsonl"
SETTINGS_PATH = DATA_DIR / "settings.json"
CHALLENGE_DIR = pathlib.Path(os.getenv("challenge_dir", str(ROOT / "challenge")))
SCENARIOS_DIR = CHALLENGE_DIR / "dev_scenarios"
SCHEMA_PATH = CHALLENGE_DIR / "report.schema.json"

for d in (DATA_DIR, RAW_DIR, EMB_CACHE_DIR, MODELS_DIR):
    d.mkdir(parents=True, exist_ok=True)
