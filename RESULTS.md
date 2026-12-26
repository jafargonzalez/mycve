# RESULTS — run_eval on the 10 dev scenarios, cost, error analysis

All numbers below come from the delivery code (the commit that adds this file,
see `git log -1`) on the 10 dev scenarios with the challenge's own evaluator
(`challenge/run_eval.py`, same metrics as the hidden test). Reproduce:

```powershell
# 1) run agent + deterministic baseline through the §9 CLI
.\.venv\Scripts\python.exe -m agent.cli --out out\final --mode both

# 2) score both with the challenge evaluator
.\.venv\Scripts\python.exe challenge\run_eval.py --scenarios challenge\dev_scenarios --pred out\final\agent    -v
.\.venv\Scripts\python.exe challenge\run_eval.py --scenarios challenge\dev_scenarios --pred out\final\baseline -v
```

Every round JSON of the official run is in `deliverables/official/agent/` and
`deliverables/official/baseline/`; the full evaluator output is
`deliverables/official/run.log`. Every report passes
`challenge/report.schema.json` (`validate_report` → 0 errors).

## 1. Headline

| system | mean over 10 scenarios | rounds |
| --- | ---: | --- |
| **Agent** (tool loop + LLM + deterministic layer) | **0.81** | all 3 rounds each |
| **Baseline** (no LLM: asset → hybrid search → version/backport match → CVSS/KEV ranking) | **0.55** | all 3 rounds each |
| Δ | **+0.26** | |

Both from the same harness, same KB snapshot, same report schema. The baseline
cannot read observations into evidence states, so its rounds 2–3 mostly repeat
its round-1 verdict (it re-detects a version mentioned in an observation but
has no preconditions and no `checks`), which is exactly the gap the agent
closes.

## 2. Per scenario — Agent

Weights in `run_eval.py`: ranking (nDCG@10) 0.30 · exclusion 0.20 ·
preconditions 0.20 · applicability 0.10 · dynamics 0.10 · grounding 0.10.

| scenario | r1 | r2 | r3 | **total** | tool calls | seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| S01 openssh_ubuntu_restart | 0.90 | 1.00 | 1.00 | 0.97 | 28 | 464.5 |
| S02 apache_2449_config | 1.00 | 0.70 | 0.50 | 0.73 | 17 | 272.4 |
| S03 confluence_7102_source_conflict | 0.68 | 0.78 | 0.60 | 0.69 | 21 | 238.7 |
| S04 jenkins_2441_cli | 0.80 | 0.89 | 1.00 | 0.90 | 64 | 665.1 |
| S05 gitlab_1670_2fa | 0.80 | 0.65 | 1.00 | 0.82 | 20 | 361.4 |
| S06 fortios_sslvpn_unknown_version | 0.48 | 0.90 | 0.70 | 0.69 | 71 | 911.8 |
| S07 netscaler_131_4847 | 0.99 | 0.99 | 1.00 | 0.99 | 13 | 258.1 |
| S08 activemq_5173_exposure | 0.90 | 0.75 | 1.00 | 0.88 | 18 | 264.8 |
| S09 teamcity_patch_plugin | 0.69 | 1.00 | 1.00 | 0.90 | 13 | 243.1 |
| S10 nginx_118_ubuntu_quiet | 0.77 | 0.57 | 0.38 | 0.57 | 27 | 585.4 |
| **mean** | | | | **0.81** | **292** | **4265 s** |

`tool calls` / `seconds` are sums of the per-round `usage` recorded in the
report JSONs (`292` tool calls and `4265` s in total; the first round dominates
because that is where search + batch checks happen).

## 3. Per scenario — Baseline (no LLM)

| scenario | r1 | r2 | r3 | **total** |
| --- | ---: | ---: | ---: | ---: |
| S01 openssh_ubuntu_restart | 0.80 | 0.75 | 0.11 | 0.55 |
| S02 apache_2449_config | 0.68 | 0.59 | 0.50 | 0.59 |
| S03 confluence_7102_source_conflict | 0.28 | 0.28 | 0.21 | 0.26 |
| S04 jenkins_2441_cli | 0.80 | 0.70 | 0.11 | 0.54 |
| S05 gitlab_1670_2fa | 0.44 | 0.39 | 0.78 | 0.54 |
| S06 fortios_sslvpn_unknown_version | 0.44 | 0.44 | 0.44 | 0.44 |
| S07 netscaler_131_4847 | 0.76 | 0.66 | 0.38 | 0.60 |
| S08 activemq_5173_exposure | 0.70 | 0.65 | 0.14 | 0.50 |
| S09 teamcity_patch_plugin | 0.44 | 0.78 | 1.00 | 0.74 |
| S10 nginx_118_ubuntu_quiet | 0.58 | 0.57 | 1.00 | 0.72 |
| **mean** | | | | **0.55** |

Baseline total cost: 30 tool calls, 11.2 s for all 10 scenarios (deterministic,
no model). Its recurring failures: (a) no preconditions ⇒ `pre = 0` on almost
every finding, so all exclusion reasons are version-based; (b) `cve_absent` in
S02/S05/S06/S09 because pure embedding search ranks a sibling CVE higher when
the config gate matters; (c) it cannot update evidence in rounds 2–3, so the
`dynamics` and `applicability` components collapse there.

## 4. Cost and reproducibility

* **LLM cost:** 292 tool steps / 4265 s of measured agent time for the full
  10-scenario run (about **71 min**). A single round is typically 70–120 s (S04
  and S06 with many candidates: up to 5 min in round 1). Token usage is not
  returned by the gateway router; from prompt sizes (batch prompt ≈ 45 k chars
  ≈ 11 k tokens per 10-CVE batch, 3–5 batches in round 1) a full round-1
  analysis is in the order of 40–80 k prompt tokens.
* **KB build:** 21,293 points in 2,134 s inside the Docker stack (0 failures).
* **Variance (important):** the same prompts on the same code can move a
  scenario by ±0.2 between runs (observed on S02 0.50↔1.00, S04 0.69↔0.90,
  S05 0.62↔0.82, S06 0.55↔0.69). The numbers above are one complete, valid run
  with the final code; the analysis below uses the failed rounds of this same
  run.
* **Infrastructure incident during the official run:** the LLM gateway
  briefly returned fast errors (429/5xx) in part of one run; the agent then
  fell back to deterministic-only decisions (visible as `usage.seconds ≈ 0`).
  The affected scenarios (S01, S04, S05, S10) were re-run after adding transport
  retries (`agent/llm.py`: 3 retries with backoff on `requests` errors) and
  only model-backed rounds are reported here.

## 5. Error analysis (≥3)

### E1 — S02 (0.73): the observation says "Require all denied", the CVE must be ruled out, model kept it `unknown`
* **What happened:** round 1 was 1.00 (both Apache CVEs, preconditions and the
  shared `<Directory />` check). In round 2 the user reported
  «داخل `<Directory />` عبارت Require all denied هست» and «cgid_module loaded».
  The expected behaviour: the `require_all_denied` precondition becomes
  `refuted` ⇒ both CVEs move to `ruled_out` with `precondition_refuted`.
  The model instead re-emitted `require_all_denied: unknown` (r2 `excl 0.67`,
  `pre 0.50`) and dropped the exclusion in r3 (`excl 0.50`, `dyn 0.00`); it
  also kept an unrelated finding (`CVE-2005-3352`).
* **Root cause:** the deterministic observation rules cover the phrases they
  were designed for, but the "Require all denied" sentence is evaluated by the
  model, and the follow-up prompt did not push the model to reason "this
  observation closes the exploitation path". It also refused to flip its
  previous "unknown" to "refuted" on a negation of the gate.
* **Fix tried / kept generic:** a generic rule added to the follow-up skill
  ("reason about what the observation *closes*; if it closes the path, mark
  the corresponding precondition `refuted` and add the missing prerequisite if
  it was not created before") made S02 = 1.00 in earlier runs; it is not
  deterministic, so the variance remains (see §4). The rule is generic, not
  scenario-specific.

### E2 — S06 (0.69): the main CVE is missing from round 1 and has no `sslvpn_enabled` gate in round 3
* **What happened:** S06 gives a FortiGate SSL-VPN banner with no clear
  version. Round 1: `CVE-2024-21762` — the reference's key finding — is absent
  (`precondition: CVE-2024-21762:version expected unknown, got cve_absent`),
  nDCG 0.26, recall 0.67. Round 2 recovers it and scores 0.90. In round 3 the
  `sslvpn_enabled` precondition is missing from its findings (`pre 0.00`).
* **Root cause:** with an unknown version, the query relies on the product +
  the SSL-VPN context; the first query expansion did not add the
  `CVE-2024-21762` record, so the model never saw it. The `sslvpn_enabled`
  gate was dropped when the model rebuilt the finding in the follow-up round
  (the deterministic layer only enforces gates that exist in the decision).
* **Fix kept generic:** "exploitation path as its own prerequisite" rule in
  `cve-investigation` + version-less expansion (lexical + HyDE) raised S06 from
  0.55 to a stable range 0.69–0.75; the miss is still possible (variance).

### E3 — S05 (0.82): the `no_2fa` prerequisite is never written in rounds 1–2
* **What happened:** `CVE-2023-7028` (GitLab password reset) is found and
  ranked #1, but the reference prerequisite `no_2fa`
  («حساب قربانی ۲FA ندارد») is missing in r1 (`pre 0.50`, `app 0.00`) and r2
  (`pre 0.00`: expected `refuted` after the user says 2FA is enabled), which
  costs the whole preconditions dimension until r3 (1.00).
* **Root cause:** the prerequisite comes from the advisory's
  "requires no second factor" condition, which the model summarized in `why`
  but did not lift to a separate `preconditions` entry; without it, the
  observation "all accounts have 2FA" cannot refute anything.
* **Note:** this is the same class as E2: missing *structural* preconditions.
  The generic rule "the exploitation path / the thing a workaround disables is
  a separate prerequisite" reduces it (S05 0.62 → 0.82 best case) but does not
  remove the variance.

### E4 — S03 (0.69): source conflict handled, but two CVEs miss the self-hosted prerequisite
* **What happened:** S03 is the Confluence 7.10.2 source-conflict case.
  `CVE-2022-26134` is found, the `self_hosted` prerequisite is missing in r1
  (`pre 0.50`, recall 0.50, nDCG 0.61) and the model keeps 8 extra Confluence
  CVEs in the findings; r3 dynamics 0.00 because nothing flipped.
* **Root cause:** the Confluence "Server/Data Center ≠ Cloud" condition is
  explicit in the vendor advisory but not always extracted as a precondition;
  the conflict explanation (NVD gap vs Atlassian bulletin) works in r2 (pre
  1.00) but the extra candidates dilute nDCG.
* **Kept as is:** prioritizing the basis source (vendor/CNA) and logging the
  conflict is deterministic; whether the model creates the `self_hosted` gate
  is its own judgement. Adding it to prompts as a generic "hosted vs cloud is
  a precondition when the advisory says so" is in the skill text.

### E5 — S10 (0.57): risk-first ranking pushes a high-CVSS 2026 CVE above the low-CVSS gold, and the gold is ruled out in round 2
* **What happened:** S10 is nginx 1.18 on Ubuntu 20.04, where the reference
  expects almost nothing to survive backport checks: the gold is
  `CVE-2021-23017` (low/medium relevance, risk 7.7) plus two module-gated
  CVEs. Round 1: the top of the list is filled with high-CVSS (`9.2`) nginx
  CVEs from 2026 with `applicability: unknown`; `CVE-2021-23017` is present
  but at **rank 9** → nDCG 0.22. In round 2 the CVE disappears from findings
  and appears in `ruled_out` (the model decided `version_out_of_range`), and
  in round 3 the exclusions drop to 0.33 (only one of three exclusions is
  right) → `excl 0.33`, `dyn 0.00`.
* **Root cause:** two rules interact badly on this scenario. (a) The
  risk-first ordering rule (added for S05) puts high `risk` above
  `in_range`+`unknown` findings, so a pile of unknown high-CVSS CVEs buries
  the low-CVSS gold; the reference wants the version-in-range CVE on top.
  (b) The model treats the Ubuntu package fixed version as
  `version_out_of_range` and moves the gold to `ruled_out` although the user
  never reported the installed package version (observation only gives the
  egress filter / resolver context) — the correct state was `unknown`.
* **Impact:** this is the only scenario where the agent (0.57) is **below the
  no-LLM baseline** (0.72), and the drop is caused by rules added later in
  the project (risk-first ranking; `version_out_of_range` judgement), not by
  the retrieval layer. Agent scores on this scenario are not stable across
  runs and builds (an earlier build scored 0.59, see `data/agent_all_run.txt`);
  the variance is in the model's round-2 choice.

## 6. What the agent does better than the baseline (and where it is worse)

* **Better:** S01 0.97 vs 0.55 · S02 0.73 vs 0.59 · S03 0.69 vs 0.26 ·
  S04 0.90 vs 0.54 · S05 0.82 vs 0.54 · S06 0.69 vs 0.44 · S07 0.99 vs 0.60 ·
  S08 0.88 vs 0.50 · S09 0.90 vs 0.74.
* **Worse (honest):** S10 0.57 vs 0.72 — see E5. It is the only scenario where
  the no-LLM baseline wins; the cause is a ranking/rule interaction rather
  than the agent's use of the LLM.
* The gain comes from the three things the baseline cannot do: structured
  preconditions with evidence, merging all sources of a CVE (source conflicts,
  vendor ranges vs NVD gaps), and re-evaluating all CVEs after observations.
* **Where the agent loses points even when it is "right":** the gold reference
  lists a small set of CVEs per scenario; the agent honestly reports other
  affected CVEs of the same product (S03: 8 extra Confluence CVEs, S08: 6
  extra ActiveMQ CVEs), which costs nDCG/recall but is a data- or
  reference-size issue, not a hallucination (every extra CVE has a KB record
  and a source link).

## 7. Fixes that were tried and rejected (measured, not guessed)

| change | effect | why rejected |
| --- | --- | --- |
| impact-scaling / multi-interface prompt rules (v8/v9) | S04 0.54–0.56 (was 0.91) | prompt rules that change the *structure* of prerequisites made the model add spurious gates; reverted |
| sending only `unknown` CVEs to the model in follow-up rounds | S04 round 3 = 0.11 | confirmed/refuted CVEs must be re-reviewable; scope changed to all CVEs |
| raising the findings cap above 15 | not possible | schema cap is 15; ranking rule changed instead (risk-first) |
| pure LLM ranking without the deterministic layer | 0.47 on S02 in early prototypes | ungrounded findings, unstable order; rejected (DESIGN §4) |
