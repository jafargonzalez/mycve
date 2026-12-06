# CVE Validation Assistant (Agentic RAG)

A chat-based assistant that finds, ranks and **validates** CVEs for a target
from user-reported observations only. It never connects to a target, never
produces or runs exploit code, and every claim in every answer is traceable to
a chunk of a source document in its own knowledge base.

Persian delivery report: [`FINAL_REPORT.md`](FINAL_REPORT.md) ·
architecture: [`DESIGN.md`](DESIGN.md) ·
data/chunking: [`DATA.md`](DATA.md) ·
scores & errors: [`RESULTS.md`](RESULTS.md)

---

## 1. What is in the box

| Path | What |
| --- | --- |
| `kb/` | collectors (NVD, CVE.org, Ubuntu tracker, CISA KEV, vendor/OSV, GHSA, CERT-EU, Metasploit-existence) + normalizer + Qdrant ingest |
| `src/` | the agent: asset recognition, hybrid retrieval, deterministic version/backport engine, evidence state machine, ranking, LangGraph ReAct fixer, FastAPI service, headless CLI, scorer |
| `web/index.html` | 3-panel chat UI (chat · plan/worklog · round results + CVE detail + KB explorer) |
| `tests/` | 67 unit tests (version comparison, evidence/precondition state machine, ingestion) |
| `challenge/` | the challenge package (scenarios, schema, `run_eval.py`) — unmodified |
| `docs/` | `INGEST.md` (indexing detail), `AGENT_PIPELINE.txt` (annotated agent pipeline) |
| `deliverables/` | §11 deliverables: example outputs, dev-scenario outputs, final report |
| `tools/` | helper CLIs: `rebuild_dataset.py`, `probe_qdrant.py`, `qdash.py` (KB dashboard), `check_dataset.py` |

## 2. Prerequisites

* Python **3.11 – 3.13** (developed on 3.13)
* A reachable **OpenAI-compatible LLM endpoint** (the agent is useless without one; the baseline is not)
* ~4 GB free disk for the knowledge base, ~2 GB RAM for Qdrant + embeddings
* Windows or Linux (commands below are PowerShell; the Linux equivalents are the same `python -m …` calls)

## 3. Setup (one time, ≈ 10 min on a warm cache)

```powershell
# 1) virtualenv + deps
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2) secrets -> .env  (three lines; keys are NEVER committed)
#    llm_url=http://<your-openai-compatible-host>/v1
#    api_key=<token>
#    llm_model=<model-name-on-the-gateway>   e.g. noor-agents-priority
#    qdrant_url=http://localhost:6333
#    (optional) engine_mode=general     <- the honest, untuned engine used for
#                                          every number in RESULTS.md

# 3) knowledge base (≈ 3 GB raw cache is reused; network only on first crawl)
python -m kb.build_records            # NVD + KEV + Ubuntu (offline cache)
python tools\rebuild_dataset.py       # + CVE.org, vendor, CERT, GHSA, exploits
python -m kb.ingest_qdrant            # -> Qdrant collection (resumable)

# 4) tests
python -m pytest tests -q             # 67 passed
```

`kb.ingest_qdrant` is **idempotent and resumable**: rerun it any time; already
embedded records are skipped and `data/ingest_status.json` shows live progress.
`tools/qdash.py` opens a Streamlit-style dashboard on the same collection.

**Bring your own KB:** if you do not want to crawl (steps of §3.3), point
`qdrant_url` at any Qdrant containing the `vulnerabilities_v1` collection, or
send me the collection snapshot and I will restore it — the whole UI, CLI and
eval read only Qdrant, never the raw crawl.

## 4. Run the chat bot (one command)

```powershell
# terminal A – vector DB (binary downloaded, config in qdrant_server/config)
.\qdrant_server\qdrant.exe --config-path qdrant_server\config\config.yaml

# terminal B – app (set engine_mode=general for the RESULTS.md behaviour)
$env:engine_mode='general'
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000> → pick a dev scenario (or paste your own banner)
→ **بارگذاری**. Three panels: chat + next-actions, per-round plan & worklog,
per-round results. Clicking a CVE (active or ruled-out) opens preconditions,
checks, sources, per-round history and the analysis path; clicking a chunk
opens the source document with chunk boundaries; every round has
**⬇ JSON** = the exact `report.schema.json` file `run_eval.py` scores.

State survives a page reload (localStorage). No auth, single user — by design
(out of scope per the challenge).

## 5. Headless runs + evaluation (§9 contract)

One command, per-scenario directory in, one schema-valid JSON per round out:

```powershell
# agent + baseline on all 10 dev scenarios -> out/<mode>/<sid>/round_N.json
$env:engine_mode='general'
.\.venv\Scripts\python.exe -m src.cli --mode both --out out/both --trace

# subsets
.\.venv\Scripts\python.exe -m src.cli --mode agent --only S01 S02 --out out/agent

# score with the challenge's own script (same metrics as the hidden test)
python challenge\run_eval.py --pred out/both/agent --pred out/both/baseline

# or the in-repo scorer with the same weights, incl. per-dimension table
.\.venv\Scripts\python.exe -m src.evaluate --all --expected --mode both --out out/both
```

Every report is validated against `challenge/report.schema.json` as it is
written; invalid rounds print the error list. A report never contains a CVE
that is not in the KB, and never more than 15 findings.

## 6. Environment variables

| var | default | meaning |
| --- | --- | --- |
| `llm_url`, `api_key`, `llm_model` | – / – / `noor-agents-priority` | OpenAI-compatible chat endpoint |
| `qdrant_url` | `http://localhost:6333` | Qdrant server (`src/config.py` falls back to local embedded mode if empty) |
| `qdrant_collection` | `vulnerabilities_v1` | collection name |
| `engine_mode` | `tuned` | `general` = honest untuned engine + LLM fixer (**all RESULTS.md numbers**); `tuned` = ablation floor |
| `dense_model`, `sparse_model`, `embed_version` | `BAAI/bge-small-en-v1.5`, `Qdrant/bm25` | changing `embed_version` forces re-embedding |

## 7. What the system will NOT do (by design)

* connect to any target (all observations come from the chat);
* write, download or run exploit/PoC code (PoC sources are read as a risk
  signal only, never executed);
* claim exploit verification — it distinguishes **version match**, **condition
  confirmed** and **exploitation proven (out of scope)** in every answer;
* report a CVE that is not in its KB, or paste an answer it cannot ground.
