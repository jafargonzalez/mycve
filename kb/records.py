"""Universal vulnerability records: one JSON object per (CVE x source).

Storage layout (no SQL, ready for a Vector Database):

    data/vulnerability_dataset/<product>/<CVE-ID>__<product>__<source>.json
    data/vulnerability_dataset/<product>/records.jsonl          # light lines (no raw_data)
    data/vulnerability_dataset/<product>/source_manifest.json

Rules implemented here (per the agreed design):
- one record belongs to exactly one source + one document + one CVE;
- missing info stays null / [];
- records from different sources are never merged;
- every record keeps document URL/title so it can be traced back;
- raw data is preserved in the .json file (records.jsonl omits it);
- embedding_content + vector_metadata are derived at save time from the
  record's OWN fields only (never merged with other sources).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re

from core import config

DATASET_DIR = config.DATA_DIR / "vulnerability_dataset"

# source.name -> source.type
SOURCE_TYPE = {
    "nvd": "aggregator",
    "cve_program": "identifier_authority",
    "cisa_kev": "exploitation_catalog",
    "ubuntu_tracker": "linux_distribution",
    "debian_tracker": "linux_distribution",
    "redhat_security": "linux_distribution",
    "suse_security": "linux_distribution",
    "almalinux_errata": "linux_distribution",
    "amazon_linux": "linux_distribution",
    "alpine_secdb": "linux_distribution",
    "github_ghsa": "advisory_database",
    "atlassian_security": "vendor_advisory",
    "atlassian_bulletins": "vendor_advisory",
    "cert_eu": "cert",
    "cert_cc": "cert",
}


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def new_record(cve_id: str, source_name: str, *, source_type: str | None = None,
               url: str | None = None, document_title: str | None = None,
               document_id: str | None = None, published_at: str | None = None,
               updated_at: str | None = None, language: str = "en") -> dict:
    """Empty skeleton in the agreed universal template; caller fills fields."""
    return {
        "record_id": f"{cve_id}::{source_name}::{document_id or cve_id}",
        "cve_id": cve_id,
        "source": {
            "name": source_name,
            "type": source_type or SOURCE_TYPE.get(source_name, "vendor_advisory"),
            "url": url,
            "document_title": document_title,
            "document_id": document_id,
            "published_at": published_at,
            "updated_at": updated_at,
            "retrieved_at": utcnow(),
            "language": language,
        },
        "vulnerability": {
            "title": None, "description": None, "summary": None, "state": None,
            "published_at": published_at, "updated_at": updated_at,
            "assigning_cna": None, "vendor": None, "product": None,
            "product_family": None, "component": None,
            "vulnerability_type": [], "cwe": [],
        },
        "severity": {"severity": None, "cvss": []},
        "versions": {
            "affected": [], "fixed": [], "unaffected": [], "affected_platforms": [],
            "affected_configurations": [], "package_names": [], "notes": None,
        },
        "attack": {
            "vector": None, "complexity": None, "privileges_required": None,
            "user_interaction": None, "scope": None, "authentication_required": None,
            "scenario": None, "prerequisites": None, "technical_details": None,
        },
        "impact": {
            "confidentiality": None, "integrity": None, "availability": None,
            "description": None,
        },
        "remediation": {
            "patches": [], "commits": [], "release_versions": [], "release_dates": [],
            "patch_description": None, "mitigations": [], "workarounds": [],
            "remediation_steps": None,
        },
        "exploitation": {
            "exploit_available": None, "exploit_references": [], "exploit_types": [],
            "exploit_verified": None, "known_exploited": None, "cisa_kev": None,
            "kev_date_added": None, "kev_due_date": None, "ransomware_use": None,
            "evidence": [],
        },
        "references": [], "related_cves": [], "related_advisories": [],
        "external_ids": [], "tags": [],
        "metadata": {
            "extraction_confidence": None, "last_verified_at": None,
            "notes": None, "raw_data": None, "raw_text": None,
        },
    }


# --------------------------------------------------------------------------
# Vector-database preparation (derived text + metadata, per single record)
# --------------------------------------------------------------------------

def _fmt_range(r: dict) -> str:
    bits = []
    if r.get("version_start"):
        bits.append(f">={'' if r.get('version_start_inclusive') else '>'}{r['version_start']}")
    if r.get("version_end"):
        bits.append(f"{'<=' if r.get('version_end_inclusive') else '<'}{r['version_end']}")
    if r.get("match_all"):
        bits.append("(version unspecified - matches everything)")
    where = r.get("platform") or r.get("package") or ""
    return f"  - {' '.join(bits) or r.get('source_note') or r.get('criteria') or '?'}" + \
           (f" [{where}]" if where else "")


def build_embedding_text(rec: dict) -> str:
    """Text to embed: only information about THIS cve from THIS source."""
    v, s = rec["vulnerability"], rec["severity"]
    lines = [f"{rec['cve_id']} | {v.get('product') or ''} {v.get('component') or ''}".strip()]
    if v.get("title"):
        lines.append(v["title"])
    if v.get("description"):
        lines.append(v["description"][:1800])
    sev = s.get("severity") or ""
    cv = (s.get("cvss") or [{}])[0]
    if sev or cv:
        lines.append(f"Severity: {sev} CVSS {cv.get('score', 'n/a')} "
                     f"({cv.get('version', '')}) {cv.get('vector', '')}")
    if v.get("cwe"):
        lines.append("CWE: " + ", ".join(v["cwe"]))
    ver = rec["versions"]
    if ver.get("affected"):
        lines.append("Affected:")
        lines.extend(_fmt_range(r) for r in ver["affected"][:25])
    if ver.get("fixed"):
        lines.append("Fixed in:")
        lines.extend("  - " + ", ".join(
            x for x in (f"{f.get('package')}", f.get("version"), f.get("platform")) if x)
            for f in ver["fixed"][:25])
    if ver.get("unaffected"):
        lines.append("Unaffected:")
        lines.extend(_fmt_range(u) for u in ver["unaffected"][:15])
    atk, exp = rec["attack"], rec["exploitation"]
    if atk.get("vector"):
        lines.append(f"Attack vector: {atk['vector']}")
    if atk.get("prerequisites"):
        lines.append("Prerequisites: " + atk["prerequisites"][:600])
    if exp.get("known_exploited"):
        lines.append(f"KNOWN EXPLOITED IN THE WILD (CISA KEV, added "
                     f"{exp.get('kev_date_added')}, due {exp.get('kev_due_date')}, "
                     f"ransomware: {exp.get('ransomware_use')})")
    rem = rec["remediation"]
    if rem.get("release_versions"):
        lines.append("Upgrade to: " + ", ".join(str(x) for x in rem["release_versions"][:15]))
    if rem.get("patch_description"):
        lines.append("Patch: " + rem["patch_description"][:600])
    if rem.get("mitigations"):
        lines.append("Mitigations: " + "; ".join(rem["mitigations"][:5])[:600])
    refs = [r["url"] for r in rec["references"] if r.get("url")][:8]
    if refs:
        lines.append("References: " + " ".join(refs))
    if rec["source"].get("url"):
        lines.append(f"Source: {rec['source']['name']} - {rec['source']['url']}")
    text = "\n".join(l for l in lines if l)
    return text[:4000]


def build_vector_metadata(rec: dict) -> dict:
    v, s = rec["vulnerability"], rec["severity"]
    cv = (s.get("cvss") or [{}])[0]
    fixed = []
    for f in rec["versions"].get("fixed", []):
        if f.get("version"):
            fixed.append(f["version"])
    return {
        "cve_id": rec["cve_id"],
        "product": v.get("product"),
        "vendor": v.get("vendor"),
        "product_family": v.get("product_family"),
        "component": v.get("component"),
        "source_name": rec["source"]["name"],
        "source_type": rec["source"]["type"],
        "severity": s.get("severity"),
        "cvss_score": cv.get("score"),
        "published_at": v.get("published_at") or rec["source"].get("published_at"),
        "vulnerability_type": v.get("vulnerability_type", []),
        "cwe_ids": v.get("cwe", []),
        "known_exploited": rec["exploitation"].get("known_exploited"),
        "fixed_versions": sorted(set(fixed))[:20],
        "package_names": rec["versions"].get("package_names", []),
        "tags": rec.get("tags", []),
    }


# --------------------------------------------------------------------------
# Saving
# --------------------------------------------------------------------------

def save_record(product_key: str | None, rec: dict) -> None:
    prod = product_key or "unmapped"
    folder = DATASET_DIR / prod
    folder.mkdir(parents=True, exist_ok=True)
    rec["embedding_content"] = {
        "title": rec["vulnerability"].get("title") or rec["cve_id"],
        "text": build_embedding_text(rec),
        "language": rec["source"].get("language") or "en",
    }
    rec["vector_metadata"] = build_vector_metadata(rec)
    doc_key = (rec["source"].get("url") or rec["source"].get("document_id")
               or rec["cve_id"])
    rec["record_id"] = f"{rec['cve_id']}::{rec['source']['name']}::{hashlib.sha1(doc_key.encode()).hexdigest()[:8]}"
    base = f"{rec['cve_id']}__{prod}__{rec['source']['name']}"
    base = re.sub(r"[^A-Za-z0-9._+-]+", "_", base)
    target = folder / f"{base}.json"
    if target.exists():
        try:
            old = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            old = {}
        if old.get("source", {}).get("url") != rec["source"].get("url"):
            # same CVE + source but ANOTHER document -> keep both files
            h = hashlib.sha1(doc_key.encode()).hexdigest()[:6]
            target = folder / f"{base}__{h}.json"
    target.write_text(json.dumps(rec, ensure_ascii=False, indent=1),
                      encoding="utf-8")


def finalize(product_key: str | None, manifest_sources: dict[str, dict]) -> None:
    """Rewrite records.jsonl (light) + source_manifest.json for one product."""
    prod = product_key or "unmapped"
    folder = DATASET_DIR / prod
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / "records.jsonl", "w", encoding="utf-8") as f:
        for p in sorted(folder.glob("*.json")):
            if p.name == "source_manifest.json":
                continue
            rec = json.loads(p.read_text(encoding="utf-8"))
            light = json.loads(json.dumps(rec, ensure_ascii=False))
            light["metadata"]["raw_data"] = None
            f.write(json.dumps(light, ensure_ascii=False) + "\n")
    manifest_path = folder / "source_manifest.json"
    merged: dict = {"sources": {}}
    if manifest_path.exists():
        try:
            merged = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    merged.setdefault("sources", {}).update(manifest_sources)
    manifest = {
        "product": prod,
        "generated_at": utcnow(),
        "sources": merged["sources"],
    }
    (folder / "source_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")


def existing_products() -> dict[str, str]:
    """cve_id -> product_key learned from already-saved NVD records."""
    out: dict[str, str] = {}
    for prod_dir in DATASET_DIR.glob("*"):
        if not prod_dir.is_dir():
            continue
        for p in prod_dir.glob("*__*__*.json"):
            cve, prod, src = p.stem.split("__", 2)
            if src == "nvd" and prod != "unmapped":
                out.setdefault(cve, prod)
    return out
