"""Build universal JSON records for every (CVE x source) from cached raw data.

Sources handled offline (no network, reads data/raw caches):
  nvd          <- data/raw/nvd/*.json        (NVD API 2.0 window responses)
  cisa_kev     <- data/raw/kev/kev.json
  ubuntu_tracker <- data/raw/ubuntu/ucl_*.json (list pages with full CVE objects)

Each record is saved to data/vulnerability_dataset/<product>/<CVE>__<product>__<source>.json
plus records.jsonl + source_manifest.json per product.

Usage: python -m kb.build_records [--only openssh,httpd]
"""
from __future__ import annotations

import argparse
import json
import re

from core import config
from core.products import PRODUCTS, BY_KEY, APT_TO_PRODUCT
from kb import records as R

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# sanitized cpe criteria -> product key (filename prefix in the nvd cache)
CRITERIA_TO_PRODUCT: dict[str, str] = {}
for _p in PRODUCTS:
    for _c in _p.cpe_criteria:
        CRITERIA_TO_PRODUCT[re.sub(r"[^a-z0-9]+", "_", _c.lower()).strip("_")] = _p.key


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def parse_vector(vec: str | None) -> dict:
    out = {}
    if not vec:
        return out
    for part in vec.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k] = v
    return out


# ---------------------------------------------------------------- NVD ------

def nvd_record(vuln: dict, product_key: str) -> dict:
    c = vuln["cve"]
    cid = c["id"]
    desc = next((d["value"] for d in c.get("descriptions", [])
                 if d.get("lang") == "en"), "")
    meta = c.get("cveMetadata", {})
    p = BY_KEY[product_key]
    rec = R.new_record(
        cid, "nvd", url=f"https://nvd.nist.gov/vuln/detail/{cid}",
        document_title=cid, document_id=cid,
        published_at=c.get("published"), updated_at=c.get("lastModified"))
    v = rec["vulnerability"]
    v["description"] = desc
    v["title"] = None      # NVD has no title of its own; avoid duplicating desc
    v["vendor"] = p.name.split(" ")[0]
    v["product"] = p.name
    v["assigning_cna"] = meta.get("assignerShortName")
    v["state"] = {"Awaiting Analysis": "pending", "Modified": "modified",
                  "Analyzed": "analyzed", "Disputed": "disputed",
                  "Rejected": "rejected"}.get(
                      meta.get("vulnStatus", ""), meta.get("vulnStatus"))
    for w in c.get("weaknesses", []) or []:
        for d in w.get("description", []):
            if d.get("value", "").startswith("CWE-"):
                v["cwe"].append(d["value"])
    v["cwe"] = sorted(set(v["cwe"]))

    # every CVSS entry kept (NVD + CNA), no merging
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for e in (c.get("metrics", {}) or {}).get(key, []) or []:
            d = e.get("cvssData", {})
            if d.get("baseScore") is None:
                continue
            src = e.get("sourceType") or e.get("source") or None
            etype = e.get("type") or ("Primary" if src and "nvd@nist" in src.lower()
                                      else "CNA")
            rec["severity"]["cvss"].append({
                "version": ver, "score": d.get("baseScore"),
                "severity": d.get("baseSeverity") or e.get("classification"),
                "vector": d.get("vectorString"), "source": src, "type": etype})
    top = next((x for x in rec["severity"]["cvss"] if x["type"] == "Primary"
                and x["source"] and "nvd" in str(x["source"]).lower()),
               next((x for x in rec["severity"]["cvss"] if x["type"] == "Primary"),
                    rec["severity"]["cvss"][0] if rec["severity"]["cvss"] else None))
    rec["severity"]["severity"] = R.severity_from_score(top["score"]) if top else None

    affected, notes = [], []
    for cfg in c.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            walk_node(node, affected, notes)
    rec["versions"]["affected"] = affected
    n_all = sum(1 for a in affected if a.get("match_all"))
    n_single = sum(1 for a in affected
                   if a.get("version_start") == a.get("version_end")
                   and a.get("version_start"))
    if n_all:
        notes.append(f"NVD contains {n_all} cpeMatch entries without any version "
                     "bound; they match every version and must be treated as unknown.")
    if n_single > 8:
        notes.append(f"NVD enumerates {n_single} single-version entries instead of "
                     "a range; verify against the vendor advisory.")
    rec["versions"]["notes"] = " ".join(notes) or None

    vec = parse_vector(top["vector"] if top else None)
    rec["attack"] = {
        "vector": vec.get("AV"), "complexity": vec.get("AC"),
        "privileges_required": vec.get("PR") or vec.get("Au"),
        "user_interaction": vec.get("UI"), "scope": vec.get("S"),
        "authentication_required": vec.get("Au"),
        "scenario": None, "prerequisites": None, "technical_details": None}
    if top:
        rec["impact"] = {
            "confidentiality": vec.get("C"), "integrity": vec.get("I"),
            "availability": vec.get("A"), "description": None}

    for r in c.get("references", []) or []:
        tags = r.get("tags", []) or []
        rtype = "patch" if "Patch" in tags else ("exploit" if "Exploit" in tags else None)
        rec["references"].append({"title": None, "url": r.get("url"),
                                  "source": "NVD", "type": rtype})
        if "Patch" in tags and r.get("url"):
            rec["remediation"]["patches"].append(
                {"patch_id": None, "title": None, "url": r["url"], "commit_hash": None,
                 "commit_url": None, "release_version": None, "release_date": None,
                 "patch_type": "reference", "description": None})
        if "Exploit" in tags and r.get("url"):
            rec["exploitation"]["exploit_available"] = True
            rec["exploitation"]["exploit_references"].append(r["url"])
    rec["tags"].append("nvd")
    rec["metadata"]["raw_data"] = {"configurations": c.get("configurations", []),
                                   "metrics": c.get("metrics", {}),
                                   "vulnStatus": meta.get("vulnStatus")}
    return rec


def walk_node(node: dict, affected: list, notes: list, constraint=False):
    for cm in node.get("cpeMatch", []) or []:
        crit = cm.get("criteria", "")
        parts = crit.split(":")
        prod = parts[4] if len(parts) > 4 else None
        ver = parts[5] if len(parts) > 5 else None
        if not cm.get("vulnerable"):
            continue
        has_bounds = any(cm.get(k) for k in ("versionStartIncluding",
                         "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))
        entry = {
            "version_start": cm.get("versionStartIncluding") or cm.get("versionStartExcluding"),
            "version_start_inclusive": bool(cm.get("versionStartIncluding")),
            "version_end": cm.get("versionEndIncluding") or cm.get("versionEndExcluding"),
            "version_end_inclusive": bool(cm.get("versionEndIncluding")),
            "status": "affected", "platform": None, "package": None,
            "cpe_product": prod, "criteria": crit,
            "source_note": None,
        }
        if ver not in ("*", "-", None):
            entry["version_start"] = entry["version_start"] or ver
            entry["version_end"] = entry["version_end"] or ver
            entry["version_start_inclusive"] = entry["version_end_inclusive"] = True
        if not has_bounds and entry["version_start"] is None:
            entry["match_all"] = True
        if constraint or node.get("negate"):
            entry["status"] = "constraint"
            entry["source_note"] = "AND-node: this component must also be present"
        affected.append(entry)
    for ch in node.get("children", []) or []:
        walk_node(ch, affected, notes, constraint or bool(node.get("negate")))


def build_nvd(only: set[str]) -> dict[str, dict]:
    counts: dict[str, dict] = {}
    folder = config.RAW_DIR / "nvd"
    for path in sorted(folder.glob("*.json")):
        product_key = None
        for crit_key, pk in CRITERIA_TO_PRODUCT.items():
            if path.name.startswith(f"nvd_{crit_key}_"):
                product_key = pk
                break
        if not product_key or (only and product_key not in only):
            continue
        data = load_json(path)
        if not isinstance(data, dict):
            continue
        for vuln in data.get("vulnerabilities", []):
            cid = vuln["cve"]["id"]
            if not CVE_RE.fullmatch(cid):
                continue
            rec = nvd_record(vuln, product_key)
            R.save_record(product_key, rec)
            m = counts.setdefault(product_key, {"nvd": {"records": 0}})
            m["nvd"]["records"] = m["nvd"].get("records", 0) + 1
    return counts


# --------------------------------------------------------------- KEV -------

def build_kev(product_of_cve: dict[str, str], only: set[str]):
    path = config.RAW_DIR / "kev" / "kev.json"
    data = load_json(path)
    if not isinstance(data, dict):
        print("[build] kev cache missing")
        return {}
    counts: dict[str, dict] = {}
    for e in data.get("vulnerabilities", []):
        cid = e.get("cveID", "")
        prod = product_of_cve.get(cid)
        if only and (prod or "unmapped") not in only:
            continue
        rec = R.new_record(cid, "cisa_kev",
                           url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                           document_title="CISA KEV Catalog", document_id=cid,
                           published_at=e.get("dateAdded"),
                           updated_at=data.get("dateReleased"))
        rec["vulnerability"]["title"] = e.get("vulnerabilityName")
        rec["vulnerability"]["vendor"] = e.get("vendorProject")
        rec["vulnerability"]["product"] = e.get("product")
        if isinstance(e.get("product"), list):
            rec["vulnerability"]["product"] = ", ".join(map(str, e["product"]))
        rec["exploitation"].update({
            "known_exploited": True, "cisa_kev": True,
            "kev_date_added": e.get("dateAdded"), "kev_due_date": e.get("dueDate"),
            "ransomware_use": (str(e.get("knownRansomwareCampaignUse") or "")
                               .strip().lower() == "known"),
            "evidence": [e.get("notes") or ""][:1]})
        rec["remediation"]["remediation_steps"] = e.get("requiredAction")
        rec["versions"]["notes"] = e.get("notes")
        rec["tags"] = ["kev"]
        rec["metadata"]["raw_data"] = e
        R.save_record(prod, rec)
        m = counts.setdefault(prod or "unmapped", {})
        m["cisa_kev"] = {"records": m.get("cisa_kev", {}).get("records", 0) + 1,
                         "url": "https://raw.githubusercontent.com/cisagov/kev-data"}
    return counts


# ---------------------------------------------------------- Ubuntu ---------

UBUNTU_STATUS_MAP = {"released": "fixed", "not-affected": "unaffected",
                     "DNE": "unaffected", "active": "affected",
                     "needed": "affected", "ignored": "unknown"}


def ubuntu_record(cve: dict) -> dict | None:
    cid = cve.get("id", "")
    if not CVE_RE.fullmatch(cid):
        return None
    rec = R.new_record(
        cid, "ubuntu_tracker", url=f"https://ubuntu.com/security/{cid}",
        document_title=f"{cid} Ubuntu Security CVE Page", document_id=cid,
        published_at=cve.get("published"), updated_at=cve.get("published"))
    rec["vulnerability"]["description"] = cve.get("description")
    rec["vulnerability"]["title"] = None
    rec["vulnerability"]["vendor"] = "Ubuntu (backport packaging)"
    rec["vulnerability"]["product"] = "Ubuntu"
    pkgs = cve.get("packages", []) or []
    table_lines = []
    products = set()
    for pkg in pkgs:
        name = pkg.get("name", "")
        rec["versions"]["package_names"].append(name)
        products.add(APT_TO_PRODUCT.get(name))
        for s in pkg.get("statuses", []) or []:
            rel = s.get("release_codename", "")
            status = s.get("status", "")
            desc = (s.get("description") or "").strip()
            mapped = UBUNTU_STATUS_MAP.get(status, "unknown")
            if mapped == "fixed" and desc:
                rec["versions"]["fixed"].append({
                    "package": name, "version": desc, "platform": rel,
                    "source_note": "Ubuntu fixed package version (backport)"})
                rec["remediation"]["patches"].append({
                    "patch_id": None, "title": f"Ubuntu {rel} update",
                    "url": f"https://ubuntu.com/security/{cid}", "commit_hash": None,
                    "commit_url": None, "release_version": desc, "release_date": None,
                    "patch_type": "distro_package", "description": None})
            elif mapped == "unaffected":
                rec["versions"]["unaffected"].append({
                    "version_start": None, "version_end": None, "status": "unaffected",
                    "platform": rel, "package": name, "source_note": f"{status}: {desc}"})
            table_lines.append(f"  {name} | {rel} | {status}"
                               + (f" | {desc}" if desc else ""))
    hit = next((x for x in products if x), None)
    rec["tags"] = ["ubuntu", "distro-status"]
    rec["metadata"]["raw_text"] = "\n".join(table_lines)
    rec["metadata"]["raw_data"] = cve
    notes = cve.get("notes")
    if notes and not isinstance(notes, str):
        notes = json.dumps(notes, ensure_ascii=False)
    rec["versions"]["notes"] = (notes or "")[:2000] or None
    return rec, hit


def build_ubuntu(only: set[str]) -> dict[str, dict]:
    counts: dict[str, dict] = {}
    seen: set[str] = set()
    for path in sorted((config.RAW_DIR / "ubuntu").glob("ucl_*.json")):
        data = load_json(path)
        if not isinstance(data, dict):
            continue
        for cve in data.get("cves", []):
            cid = cve.get("id", "")
            if cid in seen:
                continue
            seen.add(cid)
            out = ubuntu_record(cve)
            if not out:
                continue
            rec, product_key = out
            if only and (product_key or "unmapped") not in only:
                continue
            R.save_record(product_key, rec)
            key = product_key or "unmapped"
            m = counts.setdefault(key, {})
            m["ubuntu_tracker"] = {
                "records": m.get("ubuntu_tracker", {}).get("records", 0) + 1,
                "url": "https://ubuntu.com/security/cves"}
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma list of product keys")
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()}

    all_counts: dict[str, dict] = {}

    def merge(src: dict):
        for pk, sources in src.items():
            all_counts.setdefault(pk, {}).update(sources)

    merge(build_nvd(only))
    product_of_cve = R.existing_products()
    merge(build_kev(product_of_cve, only))
    merge(build_ubuntu(only))

    for pk, sources in all_counts.items():
        R.finalize(None if pk == "unmapped" else pk, sources)
        print(f"[build] {pk}: " + ", ".join(f"{s}={c.get('records')}"
                                            for s, c in sorted(sources.items())))
    total = sum(c.get("records", 0) for s in all_counts.values() for c in s.values())
    print(f"[build] total records: {total}")


if __name__ == "__main__":
    main()
