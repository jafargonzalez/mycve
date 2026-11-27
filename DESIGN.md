# DESIGN.md — architecture, agent decisions, ranking formula

(≤3 pages. Data/chunking in DATA.md, scores/errors in RESULTS.md,
annotated pipeline dump in docs/AGENT_PIPELINE.txt.)

## 1. Shape of the system

```
                 ┌────────────────────────── deterministic engine (no LLM) ─────────────────────────┐
profile / chat ─► assets.recognize ─► kbmatch (hybrid + structured version match + Ubuntu backports) │
                 │        seed: verdicts, derived gates, observation effects, ranking               │
                 └───────────────┬──────────────────────────────────────────────────────────────────┘
                                 ▼  draft state
                 ┌───────────── LangGraph ReAct FIXER (LLM, bounded audited tools) ─────────────┐
                 │ audit (list_findings/list_product_cves) → correct (derive gates, apply       │
                 │ updates, add finding, relabel, propose check, rule out) → recompute → finish │
                 └───────────────┬──────────────────────────────────────────────────────────────┘
                                 ▼  shared state (single source of truth)
                 src.report.build_report → schema-valid round_N.json  (identical writer for
                 UI download, CLI, and baseline; UI never re-renders from prose)
```

Storage: JSON dataset on disk (source of truth) → **Qdrant** hybrid collection
(16,526 points = one per CVE×source-document, never merged). Retrieval: dense
BGE-small + BM25 fused; version comparison is *never* vector search — ranges
are structured and evaluated by `src/versions.py` (Debian `dpkg_vercmp` +
generic vercmp).

Baseline mode (§5.4 of the challenge) = the exact same pipeline with the ReAct
box removed (`src/baseline.py`): version match + CVSS ordering. Same seed code
path, same report writer — the comparison is honest.

## 2. How the Agent decides (and stops)

Every round: the engine seeds, the LLM plans (5-line plan, streamed to the
UI), then a ReAct loop with **hard budgets**: ≤3 `kb_search`, ≤6 `get_cve`,
≤40 steps, 300 s. Tools that *change state* are bounded and audited:

| tool | guard |
|---|---|
| `add_finding` | CVE must exist in KB; invented preconditions are marked `required=False` hypotheses and **engine-owned gate tokens are rejected** (the LLM cannot fake a version gate); sources required |
| `derive_advisory_gates` | only rule-table gates backed by KB chunks (chunk_id cited) |
| `apply_updates` | must cite real observation ids; a refutation that contradicts a satisfied claim needs `resolve=true` (restart/verified-package evidence) or it becomes a **contradiction**, never a silent overwrite |
| `relabel_finding` | upgrade-only, bounded by the label lattice, needs cited evidence (KEV+CVSS+version playbook); recorded in notes |
| `rule_out` | refuses when an open contradiction exists without decisive evidence |
| `finish_analysis` | gate: open unknown-required preconditions without checks keep the round `in_progress`; round 3 finalizes mechanically |

Stop reasons are explicit and shown in the UI (`stop_reason`). The run path
differs per input — visible in the worklog panel — satisfying §5.4
("input-dependent execution path"). **No CVE can appear in an output that is
not in the KB**: reports are assembled from state that only KB tools create.

## 3. Ranking formula (transparent, from `src/ranking.py`)

```
score = 0.65·applicability + 0.35·(risk/10)      (+small sort-only boost when a
                                                  finding carries engine-derived config gates)
applicability = base(verdict) adjusted by precondition evidence:
  base: in_range .55 | sources-conflict .45 | unknown version .35 |
        no/out-of-range .05 | Ubuntu-asset caps at .30 (number alone lies)
  +.30 all required gates satisfied; required-unknown caps at .45;
  required-refuted −.90 (and the finding moves to ruled_out)
risk = CVSS (v3 else v2) + 0.7 if KEV, capped 10; observation risk_adj ±4
labels: ≥.75 high | ≥.45 medium | ≥.15 low | else unknown
```

Probability (does it apply?) and impact (what if it does?) stay visibly
separate fields everywhere: `applicability(_label)` vs `risk`. Tie-break:
risk, then recency. Report keeps ≤15 findings (eval limit), rest are noted.

## 4. Conflicting sources policy

Version ranges are unioned per source. On disagreement the engine (a) keeps
both ranges, (b) records a **contradiction** visible in the report/UI,
(c) evaluates applicability against the union but *never* raises an Ubuntu
package above "unknown" without dpkg evidence, and (d) prefers the
vendor/CNA statement for product-specific ranges (this is what rescues
CVE-2022-26134 from the NVD CPE gap — Example-3 class). Which field came from
which source is queryable per finding (sources[] with chunk_ids → UI shows
the chunk text + document with boundaries).

## 5. Three decisions I would defend, with the rejected alternative

1. **LLM as FIXER of a deterministic draft, not free author.**
   *Chosen:* a conservative untuned engine seeds every round; the LLM only
   corrects/completes through audited tools; report assembly is code.
   *Rejected:* classic ReAct-first (agent searches, then writes findings) —
   measured 0.61→0.47 on S02-style config traps: nondeterministic seeds,
   ungrounded findings, schema drift. The fixer design moved the same
   scenarios to 0.95–1.00 with the **same** guardrails.
   *Cost:* the fixer occasionally under-fixes (see RESULTS error #2).
2. **Evidence state machine instead of LLM memory.**
   *Chosen:* claims are per-evidence, refuted-wins needs `resolve`,
   conflicts → contradictions, refuted-required → ruled_out with reason_key.
   *Rejected:* letting the LLM restate status each round — silent
   resurrection of ruled-out CVEs and "quiet overwrite" of contradictions,
   both seen in early prototypes and both forbidden by §5.3. 34 unit tests
   pin this module now.
3. **Per-source points, merged only at analysis time.**
   *Chosen:* one Qdrant point per source-document with full metadata.
   *Rejected:* one merged record per CVE — smaller DB, but destroys
   field-level provenance (challenge §7) and source-conflict reporting; the
   merge-at-read cost is ~zero at 16.5 k points.

## 6. Stack

Python 3.13, FastAPI + SSE streaming, LangGraph/LangChain (ReAct only),
Qdrant (server mode) + fastembed (ONNX BGE + BM25, CPU-only), SQLite helper
KB, plain vanilla-JS RTL UI (no framework — one HTML file, reload-safe via
localStorage). LLM: internal OpenAI-compatible gateway; the system is
model-agnostic behind `src/llm.py`. Assistant used: GitHub Copilot agent
(challenge §12 disclosure).
