# Final delivery report — CVE identification & validation assistant (Agentic RAG)

> Core documents: `README.md` / `README_FA.md` (run) · `DESIGN.md` / `DESIGN_EN.md`
> (architecture & decisions) · `DATA.md` / `DATA.EN.md` (data & chunking) ·
> `RESULTS.md` (scores, cost, error analysis) · `docs/AGENT_PIPELINE.txt`
> (annotated pipeline). Persian version of this report: `FINAL_REPORT_FA.md`.

## 1. One-paragraph summary

From messy input (banners, HTTP headers, `dpkg -l` output, free text) the system
recognises the product and version, searches a **21,293-chunk** knowledge base
(**8,426** unique CVEs from **24 public sources**: NVD, CVE.org, CISA KEV,
Ubuntu/Debian/RedHat/SUSE/Alma/Amazon/Alpine trackers, vendor advisories
(Apache httpd, Tomcat, Drupal, Joomla, Grafana, Jenkins, nginx, Atlassian,
Palo Alto, Fortinet, OpenSSH release notes), GHSA, CERT-EU) with hybrid
retrieval (BGE dense + BM25 on Qdrant, RRF), and
returns a ranked list that shows **applicability probability** and **impact**
separately, a status + evidence for every precondition, and concrete
non-destructive checks for the unknown ones.

Architecture in three layers: a **deterministic engine** (`core/` + parts of
`agent/`) does asset recognition, version/backport comparison, source merging,
precondition rules, scoring, ranking and report building; the **agent**
(`agent/agent_loop.py` + 13 tools in `tools/`) picks the next tool from the
state and asks the model for preconditions/checks/conflicts; the **data layer**
(`kb/`) collects, normalises (rule-based) and indexes. The report is built by
code, never by the model: always schema-valid, never a CVE outside the KB and
every claim carries a source.

**Result on the 10 dev scenarios with the challenge evaluator (`run_eval`):**

| system | mean over 10 scenarios |
| --- | ---: |
| Agent (tool loop + LLM + deterministic layer) | **0.81** |
| No-LLM baseline (same CLI, same schema) | **0.55** |

Per-scenario/per-round/per-dimension detail and the error analysis are in
`RESULTS.md`; official outputs in `deliverables/official/` and the evaluator
log in `deliverables/official/run.log`.

## 2. §11 deliverables

| # | item | status | where |
| --- | --- | --- | --- |
| 1 | Git repo with commit history | ✅ | `git log` (scaffolding, development, cleanup commits) |
| 2 | One-command chat bot, clean-machine setup ≤15 min | ✅ | `docker compose up -d --build` (`qdrant`, `kb`, `api`); key in `.env` (README §3) |
| 3 | 3–5 min video | ✅ (previous UI build) | `final_report_new.mp4` — the same flow is walkable in the current UI |
| 4 | Outputs of the 3 examples + 2 dev scenarios, all rounds | ✅ | `deliverables/outputs/` (round JSON + dialogue) and `deliverables/official/` |
| 5 | `DESIGN.md` (≤3 pages) with 3 decisions + rejected alternatives | ✅ | `DESIGN.md` / `DESIGN_EN.md` |
| 6 | `DATA.md` (sources, merging, chunking, stats, gaps, fixed slice) | ✅ | `DATA.md` / `DATA.EN.md` + `data/samples/` + `tools/kb_stats.py` |
| 7 | `RESULTS.md` (agent/baseline scores, cost, ≥3 error analyses) | ✅ | `RESULTS.md` (5 analyses) |
| 8 | Unit tests for version comparison & precondition updates | ✅ | `tests/` — 94 tests |

## 3. What is honestly incomplete

- **S10 is the only scenario where the agent (0.57) scores below the no-LLM
  baseline (0.72):** an interaction of the later risk-first ranking rule and
  a `version_out_of_range` judgement on the Ubuntu-fixed package (E5 in
  `RESULTS.md`). The 10-scenario mean is 0.81 vs 0.55 for the baseline.
- **No KB-explorer page in the UI:** sources are shown with name, link,
  `chunk_id` and what they support, but the per-chunk text / boundary view
  (§6–§7 of the brief) is only available on disk (`data/vulnerability_dataset`,
  `data/samples/05_current_chunks.md`).
- **Nmap XML** input (bonus) and **live web/GHSA retrieval** (bonus) are not
  implemented.
- **Model variance:** the same prompt on the same code moves a scenario by
  ±0.2 on `run_eval` (examples in `RESULTS.md` §4). In part of one official run
  the LLM gateway returned fast transient errors and a batch silently fell back
  to deterministic-only decisions; `agent/llm.py` now retries transport errors
  (3 tries with backoff) and the affected scenarios were re-run.
- **Missing structural preconditions:** in some rounds the model states a
  condition in `why` but does not emit it as a separate `preconditions` entry
  (S05 `no_2fa`, S03 `self_hosted`), which directly costs the preconditions
  dimension (E2/E3/E4 in RESULTS).
- **Uneven source coverage:** GitLab/WordPress have no vendor source;
  FortiOS/Atlassian have very few PSIRT records (DATA §1). 40.6 % of records
  have no machine-readable version range.
- **KB is a snapshot:** collected 22 Nov – 23 Dec 2026.

## 4. Points to defend in the technical interview

1. **Why the final verdict lives in code:** early runs had round-to-round
   flips and the model ignoring refuted preconditions; deterministic rules
   (`_apply_precondition_rules`) removed both (`DESIGN.md` §4 decision 1).
2. **Why each (CVE × source) is stored separately:** so "which source backs
   this claim" and source conflicts (brief example 3) stay visible; merging
   happens at analysis time with a basis-source policy (decision 2).
3. **Why every follow-up round re-reviews all CVEs:** an observation can
   refute a confirmed gate; an intermediate build scored 0.11 on S04 round 3
   (0.54 total) (decision 3).
4. **Ranking formula:** `score = 0.65×applicability + 0.35×(risk/10)`, base
   `in_range 0.55`, +0.30 when all preconditions satisfied, cap 0.45 with an
   unknown precondition, −0.90 for a refuted one, `risk = CVSS + 0.7×KEV`
   (cap 10).
5. **§5.2:** every unknown precondition yields a check with `action`,
   `expect_if_true`, `expect_if_false`, shared checks first
   (`also_resolves`), `destructive` forced to `false`.
6. **§7:** each finding carries `sources` (name, url, chunk id, "supports
   what") and `basis_source`; every point links back to its record file via
   `raw_ref`.
7. **§9:** `python -m agent.cli --out out/agent` (plus `--mode baseline|both`);
   the same JSON is downloadable from the UI's **گزارش JSON** button.

## 5. Work history (short)

- Built the knowledge base (24 sources collected, rule-based normalisation,
  hybrid Qdrant index).
- First version: deterministic engine + ReAct agent with guarded KB tools.
- Redesign: data-driven tool loop (`agent_loop` + `policy` + `tools/`), a
  no-LLM baseline from the same CLI, generic rules in prompts/skills (no
  scenario reference answers anywhere), all-CVE re-review on follow-ups,
  risk-first ranking, version range-prefix inheritance (NetScaler
  13.1-49.15), LLM transport retries.
- Cleanup: old `src/` engine and old `web/` removed; shared `core/` package;
  rewritten Docker Compose and `agent.cli`; docs (`README*`, `DESIGN*`,
  `DATA*`, `RESULTS`, `docs/*`) rewritten to match.
- Commit history: `git log --oneline`.

## 6. Pre-submission checklist

- [ ] `python -m pytest tests -q` → 94 tests.
- [ ] `docker compose up -d --build` → open `http://localhost:8000`.
- [ ] `python -m agent.cli --out out/agent` and
      `python challenge\run_eval.py --scenarios challenge\dev_scenarios --pred out\agent\agent -v`.
- [ ] Re-record the video (`final_report_new.mp4`) if the UI changed.
- [ ] `.env` is never committed (ignored); `.env.example` is committed.
