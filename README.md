# CVE Validation Assistant (Agentic RAG)

A chat-based assistant that finds, ranks and **validates** CVEs for a target
from user-reported observations only. It never connects to a target, never
produces or runs exploit code, and every claim in every answer is traceable to
a record of a source document in its own knowledge base.

Persian version: [`README_FA.md`](README_FA.md) ·
architecture: [`DESIGN.md`](DESIGN.md) (fa) / [`DESIGN_EN.md`](DESIGN_EN.md) (en) ·
data & chunking: [`DATA.md`](DATA.md) (fa) / [`DATA.EN.md`](DATA.EN.md) (en) ·
scores, cost & error analysis: [`RESULTS.md`](RESULTS.md) ·
final delivery report: [`FINAL_REPORT.md`](FINAL_REPORT.md) /
[`FINAL_REPORT_FA.md`](FINAL_REPORT_FA.md) ·
ingestion detail: [`docs/INGEST.md`](docs/INGEST.md) ·
annotated agent pipeline: [`docs/AGENT_PIPELINE.txt`](docs/AGENT_PIPELINE.txt)

---

## 1. What is in the box

| Path | What |
| --- | --- |
| `agent/` | the agent: tool-driven loop (`agent_loop.py`), deterministic scoring & report builder (`analyzer.py`, `report.py`, `version_hint.py`), hybrid retrieval (`search.py`), LLM client (`llm.py`), prompt builder (`prompts.py`), no-LLM baseline (`baseline.py`), session store (`session.py`), FastAPI app (`app.py`), headless CLI (`cli.py`) |
| `agent/web/index.html` | single-file RTL chat UI (chat · CVE list + detail · agent step chain · JSON report/baseline download) |
| `tools/` | the agent's tool implementations, one module per tool: `baseline`, `extract_asset`, `kb_search`, `analyze_batch`, `add_cve`, `extract_version`, `investigate_conflicts`, `finalize`, `plan`, `synthesize`, `report`, `observe`, `finish` + `policy.py` (data-driven next-step choice) + helpers: `common.py`, `kb_stats.py` (KB statistics → `data/kb_stats.json`), `assemble_official.py` (official outputs + `run_eval` log), `gen_outputs.py` (regenerates §8 example outputs) |
| `core/` | deterministic, LLM-free shared layer: product/asset recognition (`assets.py`, `products.py`), version comparison incl. dpkg/backport rules (`versions.py`), source-record merging (`kbmatch.py`), config (`config.py`), HTTP helper (`http.py`) |
| `cve-agent-skills/` | six investigation skills (`SKILL.md` files) appended to the model prompts (asset identification, CVE investigation, evidence evaluation, conflict resolution, investigation planning, user actions) |
| `kb/` | collectors (NVD, CVE.org/cvelistV5, CISA KEV, Ubuntu/Debian/RedHat/SUSE/Alma/Amazon/Alpine, vendor advisories, GHSA, GitLab, CERT, exploit-metadata) + rule-based normalizer + Qdrant ingest. Note: `collect_gitlab.py` exists, but the committed snapshot has no `gitlab`-source rows (24 sources, see `DATA.md`) |
| `tests/` | 94 unit tests (version comparison & range prefix rules, observation handling, asset/version extraction, ingestion/normalization, user-facing checks) |
| `challenge/` | the challenge package (dev scenarios, schema, `run_eval.py`) — unmodified |
| `deliverables/` | §11 outputs: official agent/baseline round JSONs, example-scenario outputs |
| `data/` | raw source cache, normalized dataset records, embedding cache, models; `data/samples/` holds a committed slice for review; Qdrant storage is not committed |
| `Dockerfile`, `docker-compose.yml` | one-command stack: `qdrant` + one-shot `kb` indexing + `api` (+ optional `collect` profile) |
| `scripts/` | helpers used inside the containers (`docker_kb.sh`, `docker_collect.sh`) |
| `docs/` | `INGEST.md` (indexing detail), `AGENT_PIPELINE.txt` (annotated agent pipeline) |

Knowledge base at delivery: **21,293 records = 21,293 Qdrant points**,
**8,426 unique CVEs**, **24 sources**, **21 product folders** (the 20 domain
products + `unmapped`). See `DATA.md` for statistics and known gaps.

## 2. Prerequisites

* Python **3.11 – 3.13** (developed on 3.13)
* A reachable **OpenAI-compatible LLM endpoint** with a key (the agent needs it; the baseline does not)
* Docker Desktop (for the one-command start) **or** a local Qdrant binary
* ~4 GB free disk (raw cache + dataset + models), ~2 GB RAM for Qdrant + embeddings

## 3. Quick start — Docker Compose (recommended, one command)

```powershell
# 1) secret: copy the example and fill llm_url / api_key / llm_model
Copy-Item .env.example .env      # edit the three LLM lines

# 2) build + start the stack
docker compose up -d --build     # chat bot → http://localhost:8000 ; Qdrant → http://localhost:6333/dashboard
```

What happens:

| service | role |
| --- | --- |
| `qdrant` | vector DB (collection `vulnerabilities_v1`, dense BGE + sparse BM25) with its own volume |
| `kb` | one-shot: if `data/vulnerability_dataset` is empty it runs `python -m kb.build_records`, then `python -m kb.ingest_qdrant` (idempotent, resumable). `api` waits for it to finish successfully |
| `api` | FastAPI + web UI on port **8000** (`uvicorn agent.app:app`) |
| `collect` | optional profile: fetches the public sources (`docker compose --profile collect run --rm collect`), needed only on a clean machine where `data/raw` is empty |

Notes:

* **Data lives on the host** in `./data` and is mounted at `/app/data`; models
  (`data/models`) and the dataset are reused, so a second `up` is fast.
* On a first full index the `kb` service embeds ~21k records (≈35 min on 12
  CPU cores, 0 failures). Watch it with `docker compose logs -f kb`.
* **Stop a locally running `qdrant.exe` before `docker compose up`** — both bind
  port 6333 (the container's Qdrant then serves `http://localhost:6333` to the
  host as well).
* Small ingest variants inside the container (the `command` is the script, so
  arguments go after it):

  ```powershell
  docker compose run --rm kb bash scripts/docker_kb.sh --limit 30 --dry-run
  docker compose run --rm kb bash scripts/docker_kb.sh --products openssh
  ```

* API keys are only read from `.env`; nothing secret is baked into the image.

## 4. Quick start — local development (venv)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# .env: llm_url, api_key, llm_model  (+ qdrant_url=http://localhost:6333)

# knowledge base (offline rebuild from the raw cache; network only on first crawl)
python -m kb.collect_nvd          # … plus the other kb.collect_* modules (or scripts/docker_collect.sh)
python -m kb.build_records        # data/raw  -> data/vulnerability_dataset/<product>/*.json
python -m kb.ingest_qdrant        # dataset   -> Qdrant collection (resumable, idempotent)

python -m pytest tests -q         # 94 passed

# start the chat bot
$env:qdrant_url='http://localhost:6333'
.\.venv\Scripts\python.exe -m uvicorn agent.app:app --host 127.0.0.1 --port 8000
```

A local Qdrant server can be started with
`.\qdrant_server\qdrant.exe --config-path qdrant_server\config\config.yaml`
or simply `docker compose up -d qdrant`.

## 5. Using the chat bot

Open <http://localhost:8000>. Everything is Persian/RTL, no auth, single user
(out of scope per the challenge).

1. **Write the target** (free text, banners, headers, `dpkg -l` output, ports…)
   and press **تحلیل**.
2. **CVE panel** (right): findings grouped by *تأیید شده / نامشخص / رد شده /
   نامرتبط*. Each card shows rank, applicability label + probability, risk,
   impact, `why`, the **preconditions** (status + evidence), the **suggested
   non-destructive checks** (with `expect_if_true` / `expect_if_false` and
   which other CVEs the same check settles), source conflicts, and the
   **sources** with links to the original documents; the basis source is marked.
3. **Agent chain** under the composer shows the actual sequence of tools taken
   in this run (it depends on the input; see the trace bar).
4. **Next checks** card under the answer lists the checks to perform; paste
   their results back into the chat — the next round re-evaluates **all** CVEs
   (confirmed and ruled-out ones can flip), records `changes`, and reports
   contradictions explicitly.
5. **گزارش JSON** button opens/downloads the exact `round_N.json`
   (`challenge/report.schema.json`); **بیس‌لاین JSON** shows the deterministic
   no-LLM baseline for the first message; **گفتگوی جدید** starts a fresh
   session.

The stream endpoint is `POST /api/analyze/stream` (SSE); a blocking variant
`POST /api/analyze` exists for scripts.

## 6. Headless run + evaluation (§9 contract)

```powershell
# agent on all 10 dev scenarios  -> out/agent/agent/<scenario>/round_N.json
.\.venv\Scripts\python.exe -m agent.cli --out out/agent

# subsets / other options
.\.venv\Scripts\python.exe -m agent.cli --out out/agent --only S01 S07
.\.venv\Scripts\python.exe -m agent.cli --out out/mixed --mode both   # agent + no-LLM baseline
.\.venv\Scripts\python.exe -m agent.cli --out out/agent --rounds 3 --scenarios challenge\dev_scenarios

# score with the challenge's own script (same metrics as the hidden test)
.\.venv\Scripts\python.exe challenge\run_eval.py --scenarios challenge\dev_scenarios --pred out\agent\agent -v
```

* One scenario folder in (`profile.json` + `observations_1.json` +
  `observations_2.json`), one schema-valid JSON per round out; every report is
  validated with `report.validate_report` as it is written and invalid rounds
  print an error list.
* `--mode baseline` runs the deterministic no-LLM version (asset recognition →
  hybrid search → structured version/backport comparison → CVSS/KEV ranking)
  from the same harness, so agent and baseline are directly comparable.
* A report never contains a CVE that is not in the KB and never exceeds 15
  findings.

## 7. Environment variables

| var | default | meaning |
| --- | --- | --- |
| `llm_url` | – | OpenAI-compatible base URL (include `/v1`) |
| `api_key` | – | bearer token for the gateway |
| `llm_model` | `DeepSeek-V4.1-Flash` | model name on the gateway |
| `qdrant_url` | `http://localhost:6333` (agent) / empty → embedded (kb) | Qdrant endpoint |
| `search_limit` | `30` | candidate CVEs retrieved per search (also editable in the UI) |
| `batch_size` | `10` | CVEs per model batch check |
| `stream_max_tokens` | `8000` | max tokens per model call |
| `data_dir` | `<repo>/data` | dataset / raw / models root (containers set `/app/data`) |
| `qdrant_collection` | `vulnerabilities_v1` | collection name |
| `dense_model`, `sparse_model`, `embed_version` | `BAAI/bge-small-en-v1.5`, `Qdrant/bm25`, `bge-small-en-v1.5+Qdrant-bm25+v1` | changing `embed_version` forces re-embedding |
| `ingest_batch` | `64` | ingest batch size |

## 8. Rebuilding the knowledge base from scratch

```powershell
# 1) collect raw responses (network) – raw is cached, never modified afterwards
python -m kb.collect_nvd; python -m kb.collect_kev; python -m kb.collect_ubuntu
python -m kb.build_records
python -m kb.collect_cveorg; python -m kb.collect_ghsa; python -m kb.collect_gitlab
python -m kb.collect_vendor; python -m kb.collect_advisories; python -m kb.collect_cert
python -m kb.collect_distros; python -m kb.collect_exploits
# or, in one go:  docker compose --profile collect run --rm collect

# 2) records -> Qdrant (resumable, idempotent; live progress in data/ingest_status.json)
python -m kb.ingest_qdrant                # subsets: --products openssh,activemq  --sources nvd  --limit 50 --dry-run
                                          #           --recreate  --retry-failed

# 3) statistics used in DATA.md
python tools\kb_stats.py                  # -> data/kb_stats.json

# 4) smoke checks without LLM
python -m agent.baseline "Apache HTTP Server 2.4.49"   # deterministic baseline JSON
python -m agent.cli --mode baseline --out out\b --only S01
```

A committed slice of the data (`data/samples/`) shows the raw source shapes,
the normalized records and real chunk texts with boundaries — enough to review
the format without the 1 GB crawl.

## 9. Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q     # 94 passed
```

| file | covers |
| --- | --- |
| `tests/test_versions.py` | generic/dpkg version comparison, range-prefix inheritance (`13.0`–`92.19` inside `13.1-…`), backport verdicts |
| `tests/test_agent_observation.py` | observation rules, scope selection (all CVEs re-reviewed), asset evidence upgrade |
| `tests/test_extract_version.py` | version extraction from advisory prose |
| `tests/test_add_cve.py` | referenced-CVE tool accepts only CVEs present in the KB |
| `tests/test_user_checks.py` | shared checks, pruning of checks for satisfied preconditions, check-wording normalization |
| `tests/test_ingestion.py` | normalization rules, payload build, point ids, KB stats helpers |

## 10. What the system will NOT do (by design, §10)

* connect to any target — every observation comes from the user's message;
* write, download or run exploit/PoC code (exploit-metadata is stored as a
  risk signal only and never executed; a public PoC never satisfies a
  precondition);
* claim exploitation is proven — the report distinguishes **version match**,
  **condition confirmed** and **exploitation proven (out of scope)**;
* report a CVE that is not in its KB, or paste an ungrounded answer;
* use authentication, multi-user sessions or cloud deployment (out of scope).

## 11. Known gaps / honest limitations

* **One scenario scores below the no-LLM baseline:** S10 (0.57 agent vs 0.72
  baseline). It is the only one of the ten; the cause is an interaction of the
  risk-first ranking rule with a `version_out_of_range` judgement
  (`RESULTS.md` §5, E5). Mean over 10 scenarios: 0.81 agent / 0.55 baseline.
* **KB explorer page is not implemented** in the web UI yet: sources are shown
  with name + link + chunk id + what they support, but the per-chunk text /
  boundary view (§6–§7 of the brief) is only available on disk
  (`data/vulnerability_dataset`, `data/samples/05_current_chunks.md`).
* No **Nmap XML** input parser (bonus item) and no **live web/GHSA retrieval**
  at query time (bonus item); the KB is a snapshot collected 2026-11-22 →
  2026-12-23.
* Model variance is large: the same prompt can flip a scenario by ±0.2 on
  `run_eval` (see `RESULTS.md`, error analysis). Some scenarios have a
  single-CVE miss in round 1.
* 40.6 % of KB records carry no machine-readable version range (KEV pointers,
  distro status rows, CERT bulletins); those CVEs can only be *unknown* for
  pure version matching.
* `data/vulnerability_dataset`, `data/raw`, `data/models` and the Qdrant
  storage are not in Git (size); the committed collectors + `data/samples/`
  make the build reproducible.
