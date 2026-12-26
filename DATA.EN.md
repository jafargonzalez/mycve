# DATA — sources, merging, chunking, KB statistics

Collection window: **22 Nov – 23 Dec 2026** (first crawl 22–24 Nov, refresh
22–23 Dec). Raw responses are cached under `data/raw/` and never modified
afterwards. Every number below comes from `data/kb_stats.json`, produced by
`python tools/kb_stats.py` from the live `vulnerabilities_v1` collection and
the record files. Persian version: `DATA.md`.

## 1. Sources, why chosen, collection date, record count

Total: **21,293 records = 21,293 Qdrant points**, **8,426 unique CVEs**,
**24 sources**, **21 product folders** (20 domain products + `unmapped`).
One record = one "(CVE × source document)"; nothing is merged at index time.

| source (`source_name`) | origin | records | why chosen / role | raw cache |
| --- | --- | ---: | --- | --- |
| `cve_program` | CVE.org / cvelistV5 (CNA) | 7,316 | description and affected ranges as written by the CNA; covers ranges NVD's CPE misses (Confluence 7.10) | `raw/cveorg` (2026-12-23) |
| `nvd` | NVD API 2.0 | 5,109 | CVSS and structured ranges; base for version matching | `raw/nvd` (2026-12-22) |
| `cisa_kev` | CISA KEV (official GitHub mirror) | 1,802 | proof of real exploitation; **risk signal only**, never applicability | `raw/kev` (2026-11-22) |
| `ubuntu_tracker` | Ubuntu Security Tracker | 1,256 | per-release package status — the backport ground truth for Ubuntu | `raw/ubuntu` (2026-11-23) |
| `debian_tracker` | Debian Security Tracker | 1,091 | package status / backports for Debian | `raw/debian` (12-22) |
| `redhat_security` | Red Hat Security API | 857 | RHEL package verdicts (only for RHEL-family assets) | `raw/redhat` |
| `suse_security` | SUSE CVE pages | 711 | SUSE package verdicts | `raw/suse` |
| `amazon_linux` | Amazon Linux ALAS | 364 | Amazon package verdicts | `raw/alas` |
| `alpine_secdb` | Alpine secdb | 337 | Alpine package verdicts | `raw/alpine` |
| `almalinux_errata` | AlmaLinux errata | 325 | Alma package verdicts | `raw/alma` |
| `drupal_security` | Drupal advisories | 584 | official vendor advisory | `raw/vendor` (11-24) |
| `tomcat_security` | Apache Tomcat advisories | 297 | official vendor advisory | `raw/vendor` |
| `apache_httpd_security` | Apache HTTPD advisories | 255 | official vendor advisory (config prerequisites) | `raw/vendor` |
| `jenkins_security` | Jenkins Security Advisories | 192 | official vendor advisory | `raw/vendor` |
| `grafana_security` | Grafana security releases | 148 | official vendor advisory | `raw/vendor` |
| `paloalto_security` | Palo Alto PSIRT | 115 | official PAN-OS advisory | `raw/vendor` |
| `nginx_security` | nginx advisories | 78 | official vendor advisory | `raw/vendor` |
| `joomla_security` | Joomla advisories | 39 | official vendor advisory | `raw/vendor` |
| `openssh_security` | OpenSSH release notes | 15 | fixed versions | `raw/vendor` |
| `openssh_releasenotes` | OpenSSH release notes (ranges) | 11 | ranges for OpenSSH | `raw/vendor` |
| `fortiguard_psirt` | Fortinet PSIRT | 15 | official FortiOS advisory | `raw/vendor` |
| `atlassian_security` | Atlassian bulletins | 21 | official Confluence/Jira advisory | `raw/atlassian` (12-22) |
| `github_ghsa` | GitHub Security Advisories | 184 | cross-check for OSS products | `raw/ghsa` (11-24) |
| `cert_eu` | CERT-EU / CERT-CC | 171 | independent analysis and configuration notes | `raw/cert` (12-22) |

**Source coverage per product (matters for interpreting results):** `gitlab`
comes only from `nvd` + `cve_program` (plus a few CERT/KEV rows) with no
vendor source; `wordpress` is `cve_program` + `nvd` + `ubuntu_tracker` +
`debian_tracker` (no vendor source either); `exchange` is basically
`nvd` + `cve_program`; `bigip`, `teamcity`, `netscaler`, `ivanti-ics` have no
vendor source in the index (CERT-EU partially covers them); `fortios` has
only 15 `fortiguard_psirt` records (258 CNA + 243 NVD); `confluence`/`jira`
have 15 and 6 `atlassian_security` records. `panos` (115 paloalto) and
`httpd`/`tomcat`/`jenkins`/`grafana`/`drupal`/`nginx`/`joomla`/`openssh` have
better vendor coverage.
`cisa_kev` is a risk signal only and never creates a precondition.
Exploit metadata (`exploit_available`) from `kb/collect_exploits.py` (NVD
exploit references + Metasploit index) is stored as **metadata only** — no
code is stored or executed (920 records with `exploit_available`).

## 2. Merging and source-conflict policy

Storage (`kb/`): **no merging at index time.** Each (CVE × source document) is
one JSON record and one Qdrant point with
`record_id = CVE::source::hash`, `point_id = UUID5(product_key::record_id)`.

Merging happens at analysis time in `agent/search.py::_merge_payloads` +
`core/kbmatch.py`:
- **basis source** (`basis_source`) by source-type authority:
  `vendor_advisory > identifier_authority (CNA) > advisory_database >
  aggregator (NVD) > linux_distribution > cert > exploitation_catalog`;
- **version ranges:** union of all sources' ranges, each tagged with its
  source; disagreements stay visible as `source_conflicts`/`contradictions`;
- **severity/CVSS:** from the basis source, else the most authoritative source
  that has a value;
- **version verdict:** basis source's verdict first (`version_verdicts` in
  priority order); a distro-family verdict (Ubuntu/Debian/RHEL/SUSE/…) counts
  only for an asset of that family. For Ubuntu the package verdict
  (`fixed`/`unaffected`) beats the upstream range;
- **KEV/exploitation:** OR-combined, risk side only;
- conflicts are never dropped silently — they appear in the report
  (`contradictions`, `source_conflicts`) and in the UI.

## 3. Normalization

Six regex/lookup rule sets in `kb/normalize.py` (no model); every produced
value carries the rule id that made it (e.g. `N3.r4_prior_to`). Covered:
dates (N1), package names (N2), version ranges (N3: `prior to X`,
`>=a, <b`, `through`, `all/*` → `match_all`, ambiguous ones flagged
`confidence=low`), CWE (N4), booleans (N5: `Unknown` → `null`, not `false`),
vulnerability type (N6: 46 patterns + CWE map).
Normalization runs **in memory at ingest**; record files stay untouched.
Details: `docs/INGEST.md`.

## 4. Chunking unit, size, overlap, metadata

- **Unit:** one record = one (CVE × source document) — no sliding window. The
  document is mapped to sections (description, ranges, remediation,
  exploitation, references) and two derived texts are built per record in
  `kb/texts.py`.
- **Overlap:** zero (one chunk per record; cross-source merging happens at
  analysis time).
- **Dense text:** priority-ordered, deduplicated; **budget 1,700 chars
  (≈425 tokens, safely under BGE's 512-token window)**. Over budget, whole
  low-priority lines are dropped (never a mid-identifier cut) and the result
  is hard-trimmed at 1,700.
- **Sparse text:** identifier-dense string (CVE ids, versions, CWE, packages,
  tags, vulnerability types) for BM25.
- **Payload metadata per chunk:** CVE/product identity (`cve_id`,
  `product_key`, `vendor`, `product`, `product_family`, `component`), source
  (`source_name`, `source_type`, `source_url`, `document_id`,
  `document_title`, published/updated/retrieved dates), severity, CVSS and
  vector, attack vector/requirements, CWE, vulnerability type, **structured
  ranges** (`affected_ranges`, `unaffected_ranges`, `fixed`), package names,
  KEV/exploit flags, references, `raw_ref` (record file path), normalization
  rules, `embed_version`. Payload indexes (keyword/bool/float/date) exist for
  the fields used in filters (`kb/qdrant_store.ensure_collection`).

## 5. Knowledge-base statistics (21,293 chunks)

**Dense text length in chars (the exact text that is embedded):**

| min | p25 | median | p75 | p95 | max | mean | at 1700 cap |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 27 | 292 | 511 | 702 | 1,327 | 1,700 | 548.7 | 247 chunks (1.2 %) |

**Sparse text:** min 26 · median 199 · p95 659 · max 18,434 · mean 259.4 chars.

**By product (chunks):** unmapped 3,416 · gitlab 3,005 · httpd 2,300 ·
tomcat 1,493 · wordpress 1,209 · drupal 1,189 · grafana 1,166 · bigip 1,050 ·
joomla 997 · jenkins 899 · openssh 805 · nginx 693 · panos 611 ·
teamcity 566 · fortios 544 · exchange 361 · ivanti-ics 301 · jira 289 ·
confluence 138 · netscaler 133 · activemq 128.

**Severity in records:** `none` (missing) 10,378 · MEDIUM 5,221 · HIGH 4,046 ·
CRITICAL 911 · LOW 735 · NONE 2.
**Published range:** 2000-09-01 → 2026-12-16. **8,426 unique CVEs.**

## 6. Known gaps and limitations

- **40.6 % of records (8,636) have no machine-readable version range:** mostly
  `cisa_kev` 1,802, `ubuntu_tracker` 1,256, `debian_tracker` 1,091,
  `redhat_security` 857, `suse_security` 711, `drupal_security` 583,
  `amazon_linux` 364, `alpine_secdb` 337. For pure version matching these can
  only be *unknown* (unless package verdicts / observations settle them).
  Only 12,657 records carry `affected` ranges.
- **2,522 records have no prose description** (mostly distro rows and KEV) and
  10,380 have no severity/CVSS; `risk` then falls back to other records of the
  same CVE or the default value.
- **Uneven vendor coverage** (see §1): GitLab/WordPress have no vendor source;
  FortiOS/Atlassian have very few vendor records.
- **Freshness:** a snapshot from 22 Nov – 23 Dec 2026; live web retrieval is
  not in scope. Anything newer is not in the KB.
- **`unmapped` (3,416 chunks):** records whose product attribution was not
  certain are kept without a guessed product; product-scoped searches usually
  do not surface them.
- **One record = one text:** very long documents lose their lowest-priority
  lines at 1,700 chars; the dropped detail stays on disk via `raw_ref`.

## 7. Reproducibility

```powershell
# 1) collect raw (network) and build records (or: docker compose --profile collect run --rm collect)
python -m kb.collect_nvd; python -m kb.collect_kev; python -m kb.collect_ubuntu
python -m kb.build_records
python -m kb.collect_cveorg; python -m kb.collect_ghsa; python -m kb.collect_gitlab
python -m kb.collect_vendor; python -m kb.collect_advisories; python -m kb.collect_cert
python -m kb.collect_distros; python -m kb.collect_exploits

# 2) index into Qdrant (idempotent, resumable; live progress in data/ingest_status.json)
python -m kb.ingest_qdrant

# 3) the stats quoted above
python tools\kb_stats.py        # -> data/kb_stats.json
```

The full data (~640 MB raw = 12,624 files + ~440 MB normalised records = 21,335 files + ~260 MB models/embedding cache, ~1.3 GB in total) and the Qdrant
storage are not in Git. The committed slice `data/samples/` (raw NVD/Ubuntu/
KEV shapes, a normalized record, real chunk texts) plus the collectors and
scripts make the build reproducible with stable content identity and UUID5
point ids.
