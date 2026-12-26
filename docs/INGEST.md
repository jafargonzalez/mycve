# Ingestion → Qdrant (`vulnerabilities_v1`)

JSON files under `data/vulnerability_dataset/<product>/*.json` remain the
**source of truth and are never modified**. Qdrant holds only an optimized,
searchable projection. One record = one (CVE × source document) = exactly one
Qdrant point. Sources are never merged into one point.

## Pipeline

```
.json ─► validate ─► normalize (rule/regex only) ─► Dense Text ─► BAAI/bge-small-en-v1.5 ─► dense (384, cosine)
                 └► normalized block ─────────────► Sparse Text ─► Qdrant/bm25 (fastembed) ─► sparse
                                   └──────────────► payload (+ raw_ref back to the .json file) ─► upsert (batch)
```

| Module | Role |
|---|---|
| `kb/normalize.py` | the six approved regex normalizers (dates, package, version, CWE, boolean, vulnerability_type) |
| `kb/texts.py` | Dense Text (semantic, deduped, no null tokens, 1,700-char budget) and Sparse Text (identifiers/versions/CWE/tags) builders |
| `kb/vectors.py` | BGE dense (384-d, L2-normalized) + fastembed BM25 sparse. Same code path for indexing and querying |
| `kb/qdrant_store.py` | collection schema, payload indexes, point building, filters, hybrid query |
| `kb/ingest_qdrant.py` | CLI: batched upsert, per-stage failure log, skip-existing, retry-failed |
| `tools/kb_stats.py` | KB statistics used in `DATA.md` → `data/kb_stats.json` |
| `tests/test_ingestion.py` | unit tests (normalization, payload build, point ids, stats helpers) |

## Normalizers (all regex + lookup tables, no models, no guessing)

| id | field | example before → after |
|---|---|---|
| N1 | dates | `2020-09-10T00:00:00.000Z` → `2020-09-10` (also `20200910`) |
| N2 | package | `n/a:Apache ActiveMQ` → `Apache ActiveMQ` |
| N3 | version | `prior to 5.15.12` → `end=5.15.12, exclusive`; `>=14.3, <14.3.1`; `<=`, `<`, `through`, `and earlier`; `all/*/?` → `match_all`; `R33`/`Windows RT 8.1` → `match_all + confidence=low` (flagged, never guessed) |
| N4 | cwe | `CWE-022: Path Traversal` → `CWE-22` |
| N5 | boolean | `Known` → `true`, `Unknown` → `null` (unknown ≠ false) |
| N6 | vulnerability_type | `Man In The Middle attack vulnerability` → `MITM` (~46 keyword patterns + CWE map) |

Every produced value carries the id of the rule that generated it
(`rule: "N3.r4_prior_to"`), so any rule can be audited and replayed.
Normalization happens **in memory during ingest** — nothing is written back to
the dataset files.

## Collection

- `vulnerabilities_v1`, named vectors:
  - `dense`: 384-dim, **Cosine**, `BAAI/bge-small-en-v1.5` (ONNX via fastembed, no fine-tune).
  - `sparse`: fastembed **Qdrant/bm25** token-score vectors with Qdrant
    `modifier=IDF` (fastembed emits tf-side scores; IDF weighting happens
    inside Qdrant, which is the supported way to use its BM25 scorer).
- Query-time dense embedding uses the fixed BGE retrieval prompt
  (`kb/vectors.py: QUERY_PROMPT`) — identical at index and query time.
- Payload indexes (only for fields actually used in filters):
  `cve_id, product_key, vendor, product, product_family, component,
  source_name, source_type, severity, cvss_score, attack_vector,
  privileges_required, user_interaction, cwe, tags, package_names,
  release_versions, affected/fixed_version_tokens, known_exploited, cisa_kev,
  exploit_available, exploit_verified, published_at, kev_due_date`.
- Version comparison: ranges are stored **structured**
  (`affected_ranges: {version_start, inclusive, version_end, inclusive, match_all,
  platform, package, rule, confidence}`) + keyword-token shortcuts. No string
  version comparison is done in Qdrant; real version-vs-range evaluation stays
  in `core/versions.py` (dpkg/generic vercmp) and `agent/version_hint.py`.

## Stability / idempotency

- `point_id = UUID5(namespace, product_key::record_id)` where `record_id =
  CVE::source::doc-hash` → re-running upserts the same point. The product
  folder participates because one NVD document legitimately exists as one
  record per affected product (never merged, never dropped).
- **Crash / interrupt = free resume:** every batch is committed, so re-running
  `python -m kb.ingest_qdrant` (WITHOUT `--recreate`) scrolls the existing
  `(product_key, record_id, embed_version)` set and continues where it
  stopped.
- **Live progress / ETA:** `data/ingest_status.json` is rewritten after every
  batch — watch with `Get-Content data\ingest_status.json`.
- Each point stores `embed_version`
  (`bge-small-en-v1.5+Qdrant-bm25+v1`); re-ingest skips points already written
  with the same version; change `EMBED_VERSION` (or model) in config and all
  records re-embed.
- Raw stays on disk: payload holds `raw_ref` (relative path under
  `data/vulnerability_dataset/`), never bulk raw JSON.

## Commands

```powershell
# everything (resumable; already-ingested records are skipped)
.\.venv\Scripts\python.exe -m kb.ingest_qdrant

# subsets / options
.\.venv\Scripts\python.exe -m kb.ingest_qdrant --products openssh,activemq
.\.venv\Scripts\python.exe -m kb.ingest_qdrant --sources nvd,cisa_kev
.\.venv\Scripts\python.exe -m kb.ingest_qdrant --limit 50 --dry-run   # no writes.\\.venv\\Scripts\\python.exe -m kb.ingest_qdrant --batch 128             # batch size (env: ingest_batch).\.venv\Scripts\python.exe -m kb.ingest_qdrant --recreate              # rebuild collection
.\.venv\Scripts\python.exe -m kb.ingest_qdrant --retry-failed          # replay data/ingest_failures.jsonl

# inside the Docker stack (the compose command is the script, so args follow it)
docker compose run --rm kb bash scripts/docker_kb.sh --limit 30 --dry-run

# statistics used in DATA.md
.\.venv\Scripts\python.exe tools\kb_stats.py

# retrieval smoke checks (no LLM): deterministic baseline over one scenario
.\.venv\Scripts\python.exe -m agent.cli --mode baseline --out out\b --only S01

# unit tests
.\.venv\Scripts\python.exe -m pytest tests -q
```

Config (env vars, defaults in `core/config.py`): `data_dir`,
`qdrant_dir`, `qdrant_url`/`qdrant_api_key` (switch local-embedded → server
without code change), `qdrant_collection`, `dense_model`, `dense_dim`,
`sparse_model`, `embed_version`, `ingest_batch`. The agent side reads
`qdrant_url` in `agent/config.py`.

## Failure handling

Per-stage errors (`validation | embedding | payload | qdrant`) are appended to
`data/ingest_failures.jsonl` with file, record_id, stage and error; the run
report prints read / invalid / skipped / upserted / failed-* counts and the
final point count. `--retry-failed` replays only those files.

## Verification done

- 94 unit tests pass overall (33 of them in `tests/test_ingestion.py`).
- Full stack run inside Docker Compose from an empty Qdrant volume:
  `read 21,293 · skipped 30 · upserted 21,263 · failed-* 0 ·
  collection: 21,293 points · duration 2,134 s`.
  A re-run reports `skipped 21,293, upserted 0` (no duplicates).
- Smoke: 30 records → 30 points, 0 failures; re-run skips all 30.
- Traceability: every point carries `record_id` + `raw_ref`; point →
  file `data/vulnerability_dataset/<product>/<CVE>__<product>__<source>.json`.
- Statistics: `data/kb_stats.json` (sources, products, severity, range
  coverage, dense/sparse text length distribution).
