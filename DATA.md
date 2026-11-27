# DATA.md — sources, merging, chunking, KB statistics

Collection date of every source: **2026-11-22 → 2026-11-24** (raw responses
cached under `data/raw/`, never modified afterwards). Rebuilding the whole KB
offline from that cache is one command: `python tools/rebuild_dataset.py`
(then `python -m kb.ingest_qdrant`). A fixed slice of the collected data is
committed at `data/samples/` (raw NVD/Ubuntu/KEV shapes, normalized rows, real
chunk boundaries) so the format is reviewable without the 500 MB crawl.

## 1. Sources and why

| # | Source | Points | Why chosen / role |
|---|--------|-------:|-------------------|
| 1 | **NVD** (`nvd`) | 4,178 | authoritative CVSS + structured CPE version ranges — the backbone of version matching |
| 2 | **CVE.org / CNA records** (`cve_program`) | 7,294 | the CNA's own statement: often carries version ranges and product naming NVD's CPE mapping misses (e.g. Atlassian's full Server/Data Center range) |
| 3 | **Ubuntu Security Tracker** (`ubuntu_tracker`) | 1,256 | per-release package status → the only way to detect **backports** (Example-1 class: 8.9p1 with `1:8.9p1-3ubuntu0.10` is patched) |
| 4 | **CISA KEV** (`cisa_kev`) | 1,790 | exploitation-in-the-wild signal → risk bump only, **never** applicability |
| 5 | **Vendor / OSV advisories** (apache/jenkins/tomcat/grafana/paloalto/nginx/joomla/drupal/fortiguard/openssh…) | ~1,738 | config-level gates (mod_cgi, `/cli`, resolver, SSL-VPN…) and ranges where NVD and the vendor disagree (Example-3 class) |
| 6 | **GitHub Security Advisories** (`github_ghsa`) | 184 | cross-check for OSS products (GitLab, Grafana) |
| 7 | **CERT-EU bulletins** (`cert_eu`) | 75 | third-party analysis used forApache-type advisory context |
| 8 | **Metasploit index** (`exploits`) | folded into records | existence of a public PoC = risk signal **only**; no code is ever fetched-executed (constraint §10) |

Totals: **16,526 points / 7,341 distinct CVEs**, 20 domain products +
`unmapped` (CVEs the vendor/product match could not place — kept, never
guessed onto a product).

## 2. Merging vs. keeping sources apart

**Records are never merged into one synthetic record.** One (CVE × source
document) = exactly one JSON record = exactly one Qdrant point
(`point_id = UUID5(product_key::CVE::source::doc-hash)`). Merging would destroy
the provenance the challenge demands (§7: "which field came from which source").

Merge happens at **query/analysis time** in `src/kbmatch.py`:

* severity/CVSS: NVD preferred, CNA/vendor as fallback;
* version ranges: **union** of all sources' ranges for the CVE, each range
  tagged with its source; when sources *disagree* (NVD range skips 7.10.x,
  vendor says all ≥1.3.0), both survive and the engine records a
  **contradiction**, preferring the vendor/CNA statement for product-specific
  ranges (Example-3 policy, documented in DESIGN.md §4);
* Ubuntu package status overrides the upstream number: on Ubuntu assets an
  in-range upstream version never yields more than "unknown/medium" without
  package evidence (Example-1 policy);
* KEV / PoC presence: boolean OR, risk-side only.

## 3. Normalization (rule-based, auditable, no models)

Six regex/lookup normalizers (`kb/normalize.py`), each emitted value carries
the rule id that produced it (`rule: "N3.r4_prior_to"`) — every field is
replayable and auditable. Dates, package names, version ranges
(`prior to X`, `>=a, <b`, `through`, `all/*` → `match_all + low-confidence`,
never guessed), CWE ids, booleans (`Unknown ≠ false → null`), vulnerability
type (46 patterns + CWE map). Normalization happens in memory at ingest; the
JSON files on disk remain the untouched source of truth. Full table:
`docs/INGEST.md`.

## 4. Chunking

**Unit: the record/section, not a sliding window.** Each source document is
split by section (description / affected-versions / remediation / references /
per-package status for Ubuntu trackers), and each section becomes retrievable
text. Two derived views per record (`kb/texts.py`):

* **Dense text** — priority-ordered, deduplicated prose (identifiers, title,
  description, normalized ranges, remediation) capped at **1,700 chars**
  (≈425 tokens, under the BGE 512-token window). Over-budget documents drop
  whole low-priority *lines*, never mid-identifier slices.
* **Sparse text** — identifier-rich token string (CVE ids, versions, CWE,
  packages, tags) for BM25.

Measured dense-text size over all 16,547 records
(`python tools/kb_stats.py`, script included):

| min | p25 | median | p75 | p95 | max | mean | at cap |
|----:|----:|-------:|----:|----:|----:|-----:|-------:|
| 0¹ | 253 | 474 | 672 | 1,127 | 1,700 | 504 | 128 (0.8 %) |

¹ KEV pointer-records are intentionally thin (CVE id + product + KEV dates).

**Metadata per chunk** (payload, filter-indexed): `cve_id, product_key,
vendor, product, component, source_name/type/url, document_id/title,
published/updated/retrieved_at, severity, cvss_score/vector, attack_vector,
privileges_required, cwe, affected_ranges (structured), package_names,
release_versions, known_exploited, cisa_kev, exploit_available, tags,
raw_ref, norm_rules, embed_version`. Version comparison is never done by
string search in the vector DB — structured ranges are stored, real
comparison happens in `src/versions.py` (dpkg + generic vercmp).

**Embeddings:** dense `BAAI/bge-small-en-v1.5` (384-d, cosine, ONNX via
fastembed, fixed query prompt identical at index/query time) + sparse
`Qdrant/bm25` with Qdrant IDF modifier. Hybrid (RRF-fused) retrieval.

## 5. KB statistics & known gaps (honest list)

* 16,526 points · 7,341 CVEs · 21 product folders · 21 sources represented.
* **29.2 % of records carry no usable version info** (4,822: mostly KEV
  pointers, CERT bulletins, and descriptions without ranges). Consequence,
  openly reported in answers: such CVEs can only reach "uncertain", never a
  version verdict — S10-style misses in RESULTS.md trace back here.
* Ubuntu tracking covers the 22.04/20.04 packages relevant to the domain
  products; other distros (Debian security tracker, RHEL errata) are **not**
  collected — RHEL backports would be missed; flagged as a scope decision.
* Vendor coverage is deepest for the 10 scenario products; thin vendor pages
  (e.g. Ivanti ICS) yield fewer advisory records than their NVD slice.
* Live-web re-fetching is out of scope; KB freshness = collection date above.

## 6. Reproducibility

```powershell
python tools/rebuild_dataset.py        # full dataset rebuild from data/raw cache
python -m kb.ingest_qdrant             # resumable, idempotent upsert
python tools/kb_stats.py               # the exact numbers in §4-§5
python tools/probe_qdrant.py "regreSSHion Ubuntu 8.9p1"   # retrieval smoke
```

The dataset (500 MB) and Qdrant storage stay out of git (see `.gitignore`);
the **slice** at `data/samples/` + the collectors + these scripts reproduce
the KB bit-for-bit (point ids are UUID5 of content identity).
