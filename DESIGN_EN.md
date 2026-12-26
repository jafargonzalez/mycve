# DESIGN — architecture, agent decisions, ranking formula

(≤3 pages. Data/chunking in `DATA.EN.md`, scores/errors in `RESULTS.md`,
annotated pipeline in `docs/AGENT_PIPELINE.txt`.) Persian version: `DESIGN.md`.

## 1. Shape of the system and why

| layer | folder | role | why it is separate |
| --- | --- | --- | --- |
| data | `kb/` | collect public sources, rule-based normalization, build retrieval texts, index in Qdrant | otherwise claims would rely on model memory and be ungrounded |
| deterministic engine | `core/` + parts of `agent/` | asset recognition, version/backport comparison (`version_hint`, `versions`), source-record merging (`kbmatch`), precondition rules, scoring & ranking, report building | anything rule-solvable (versions, backports, ordering, validation) must not be delegated to the LLM |
| agent | `agent/agent_loop.py` + `tools/` | choose the next tool from the current state, analyse CVEs with the model, ask for preconditions/checks/conflicts, synthesize | the model does judgement, not final arithmetic |

Round-1 flow:

```text
user text → baseline (deterministic) → extract_asset → kb_search (hybrid)
  → [add_cve | extract_version] → analyze_batch × n (batches of 10, model)
  → investigate_conflicts × m → finalize (rules + score) → plan
  → [requery ↺ | synthesize → report → finish]
```

Follow-up rounds (`stream_followup`): apply the observation, upgrade version
evidence, select the review scope (**all CVEs**), review with the model, then
the same loop.

**Retrieval:** hybrid search in Qdrant — `BAAI/bge-small-en-v1.5` (384-d,
cosine, fixed query prompt) + `Qdrant/bm25` (`modifier=IDF`), fused server-side
with RRF (`kb/qdrant_store.hybrid_search`). One point = one (CVE × source
document); `agent/search.py` collects all records of a CVE from all sources
and merges them into one `CveHit`. Version comparison never happens in the
vector search: ranges are structured and compared in code.

**Baseline:** the same deterministic path with no LLM
(`agent/baseline.py`: asset recognition → search → structured version /
backport comparison → `score = applicability × risk`), runnable from the same
CLI and schema (`agent.cli --mode baseline`) so the agent/baseline difference
is attributable to the model's role.

## 2. Agent decision logic and stopping

`agent/agent_loop.py` is the loop; at each step `tools/policy.py::decide_next(state)`
picks the next tool from the **state** (not a fixed sequence):

| state condition | next tool |
| --- | --- |
| `baseline_done == False` | `baseline` |
| empty `asset` | `extract_asset` (model + deterministic completion) |
| `search_done == False` | `kb_search` (+ query expansion when "in-range" candidates are scarce: lexical vuln-class terms from `policy.VULN_CLASS_TERMS` plus a model-written HyDE advisory / translated message — `tools/kb_search.py` + `prompts.EXPANSION`) |
| model asked for a referenced CVE (max 15) | `add_cve` (only CVEs present in the KB are accepted) |
| model asked for range extraction (max 15) | `extract_version` |
| unanalysed candidates | `analyze_batch` (batches of `BATCH_SIZE=10`) |
| CVEs with unreviewed source conflicts | `investigate_conflicts` |
| `finalized == False` | `finalize` (apply deterministic rules + score all) |
| after `finalize` | `plan`: `requery` if `total==0` or `hits<3` or ≥70 % ruled out with ≤1 open (and the requery budget — 1 in round 1, 0 in follow-ups — is free), else `synthesize` |

Budgets: `_MAX_STEPS=200`, `BATCH_SIZE=10`, `SEARCH_LIMIT=30`, up to 15
referenced CVEs and 15 range extractions, 1 requery, ≤14 expansion queries
with ≤24 new candidates.

**Stopping is a condition, not a model wish:** `status` becomes `final` only
when no remaining finding (confirmed/unknown) has an `unknown` precondition
(`_has_unknown_precondition`); otherwise `in_progress`. On round 3 (the last
round of the evaluation protocol) the answer is `final` by contract.
`stop_reason` is always present in the report and visible in the UI.

**Tools** (`tools/`, one module each, emitting `trace`/`state` events for the
UI): `baseline`, `extract_asset`, `kb_search`, `add_cve`, `extract_version`,
`analyze_batch`, `investigate_conflicts`, `finalize`, `plan`, `synthesize`,
`report`, `observe` (follow-ups), `finish`.

**Prompts & skills:** `agent/prompts.py` has six prompts (initial extraction,
batch check, synthesis, follow-up evidence review, version extraction, query
expansion); the six skills in `cve-agent-skills/` are appended to them
(`asset-identification`, `cve-investigation`, `evidence-evaluation`,
`conflict-resolution`, `investigation-planning`, `user-actions`). No reference
answer of any scenario is hard-coded; rules are generic (e.g. "refuted
precondition ⇒ rule out", "a vendor patch behaves like a version upgrade",
"an observation that closes the exploitation path refutes that prerequisite").

**Observation handling (follow-ups):** `tools/observe.py` +
`analyzer.apply_observation_rules` apply deterministic observation rules
independently of the model, upgrade version evidence when a package version /
admin panel is reported, and put **all CVEs** in the review scope; previous
decisions may flip and `changes` is recorded.

## 3. Ranking formula

```text
score = 0.65 × applicability_probability + 0.35 × (risk / 10)
```

**Risk (0–10):** merged CVSS of the basis source, else the severity map
(critical 9.5, high 8.0, medium 5.5, low 3.0); `+0.7` when the CVE is in CISA
KEV, capped at 10. KEV is a risk signal only, never applicability.

**Applicability probability (0–1):** base from the deterministic version
verdict (`version_hint.compare`):
`in_range = 0.55` · `unknown / no_range / no_version = 0.35` · ruled-out ones
(out of range, distro-fixed, refuted precondition) are 0.

Adjustments:
- all relevant preconditions `satisfied` ⇒ `+0.30`
- any `unknown` precondition ⇒ cap `0.45`
- version came only from weak evidence (footer/login banner) ⇒ cap `0.55`
- any `refuted` precondition ⇒ `−0.90` and the finding moves to `ruled_out`
  with `reason_key="precondition_refuted"`
- `not_applicable` preconditions never block confirmation.

Labels: `≥0.75 high`, `≥0.45 medium`, `≥0.15 low`, else `unknown`.
Probability and impact are two separate report fields.

**Deterministic decision rules (`_apply_precondition_rules`):** one refuted
precondition ⇒ the CVE is `ruled_out`; `confirmed` only when every relevant
precondition is satisfied and the version verdict is `in_range` with strong
evidence; otherwise `unknown`.

**Ordering:** findings (confirmed/unknown) first, then
`ruled_out`/`not_related`; within findings **risk desc, then score desc**,
then CVE id (an extra unknown precondition must not push a high-risk CVE below
a low-risk one). At most 15 findings (schema cap).

**Basis source & conflicts:** authority of source types:
`vendor_advisory > identifier_authority (CNA) > advisory_database >
aggregator (NVD) > linux_distribution > cert > exploitation_catalog (KEV)`.
Ranges of all sources are kept; disagreements are reported as
`contradictions`/`source_conflicts` with the basis source in `basis_source`.
For Ubuntu the package verdict (`fixed/unaffected` for the asset's codename)
beats the upstream range; distro-family advisories (SUSE/RedHat/…) count only
for assets of that family.

## 4. Three key decisions and the rejected alternatives

### 1) Final precondition verdicts and ranking are code, not free model output
**Chosen:** the model proposes preconditions, their status + evidence,
non-destructive checks and reasons; "refuted ⇒ ruled_out", "confirm only with
all preconditions satisfied", scoring, ranking, the 15-finding cap and JSON
validation live in `analyzer.py`/`report.py`. The model can never add a CVE
outside the KB.

**Rejected:** handing the final verdict and ranking to the model (free ReAct).
Early experiments showed large round-to-round variance, ungrounded findings
and refuted preconditions being ignored; the deterministic layer removed
these failure modes.

### 2) Store each (CVE × source) separately, merge at analysis time
**Chosen:** nothing is merged in `kb/` (21,293 records and points);
`core/kbmatch.py` + `agent/search.py` merge at query time and keep the origin
of every field (`basis_source`, `sources`, `source_conflicts`).

**Rejected:** one merged record per CVE at index time. Smaller and simpler,
but "which source does this claim rest on" would be lost and source conflicts
(the Confluence example) could not be reported.

### 3) Re-review all CVEs on every follow-up round, not only the unknown ones
**Chosen:** `observe.select_scope` always sends all CVEs (confirmed, ruled out,
unknown); a new observation can flip a confirmed CVE to ruled out and vice
versa, and `changes` records it.

**Rejected:** sending only unknown CVEs to the model in later rounds. Faster,
but in scenarios where an observation refutes a confirmed precondition the CVE
was never revisited and the round-3 score collapsed.

## 5. Technologies used and why

| tech | why |
| --- | --- |
| Python 3.13 | data processing, retrieval, version logic and evaluation in one language |
| FastAPI + SSE | API/UI separation; incremental events of the agent loop (`/api/analyze/stream`) |
| Qdrant | hybrid dense+sparse search with RRF and payload filters in one service; payload indexes for fast filtering |
| fastembed (ONNX) | runs `bge-small-en-v1.5` and `Qdrant/bm25` on CPU, no GPU, small dependency |
| `requests` to an OpenAI-compatible gateway | model-agnostic code; model swap via `.env`; `enable_thinking=False` for fast, valid JSON |
| Docker Compose | one command (`qdrant` + one-shot `kb` + `api`) with host-mounted data |
| plain HTML/JS in one RTL file, no build step | light UI with no build step; the UI needs were limited; conversation state lives on the server (`session_id`), not in the browser |
| GitHub Copilot (coding assistant) | disclosed per §12 of the brief |

**LangGraph/LangChain were intentionally not used:** the tool loop is small
and transparent (`agent_loop.py` + `policy.py`) and full control over budgets,
UI events and output validation was needed.

## 6. Security constraints baked into the design (§10)

* no network connection to the target: agent tools only touch the KB and the
  model; all observations come from the user's message;
* no exploit/PoC code is produced, downloaded or run; `kb/collect_exploits.py`
  stores metadata only (module name/reference) and a public PoC never
  satisfies a precondition;
* `report._clean_checks` forces `destructive=false` on every check;
* the report keeps three levels separate: version match (`version_hint`),
  condition confirmation (`preconditions.status`), and exploitation proof
  (out of scope — never claimed).
