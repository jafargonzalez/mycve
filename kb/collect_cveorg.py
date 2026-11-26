"""Collect CVE Program (cve.org) CNA records from the official cvelistV5 repo.

One record per CVE for the `cve_program` source: description as written by the
assigning CNA, CNA affected-version lists, CNA CVSS, references, state.
Only CVE ids already present in the dataset are fetched (plus --extra).

Layout: cves/<year>/<bucket>xxx/CVE-<year>-<n>.json
Usage: python -m kb.collect_cveorg [--only openssh] [--limit N]
"""
from __future__ import annotations

import argparse
import json

from src import config
from src.http import Http
from kb import records as R
from kb.records import DATASET_DIR

BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"


def path_for(cve_id: str) -> str:
    year, num = cve_id[4:8], int(cve_id[9:])
    return f"{BASE}/cves/{year}/{num // 1000}xxx/{cve_id}.json"


def known_cves(only: set[str]) -> dict[str, str]:
    """cve_id -> product for every CVE saved in the dataset (mapped only)."""
    out: dict[str, str] = {}
    for folder in DATASET_DIR.glob("*"):
        if not folder.is_dir():
            continue
        prod = folder.name
        if only and prod not in only:
            continue
        for p in folder.glob("*__*__*.json"):
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
                cve = rec.get("cve_id")
                if cve:
                    out.setdefault(cve, prod)
            except Exception:
                pass
    return out


VERSION_LIKE = re.compile(r"^\d[\w.\-+~]*$")
JUNK = ("", "n/a", "na", "unspecified", "unknown", "not specified", "*", "-", "none")
PRIOR_RE = re.compile(
    r"(?:prior to|before|earlier than|less than|older than|through|up to)\s+"
    r"(?:version\s+)?(\d[\w.\-]*)", re.I)
VERSION_TOKEN = re.compile(r"\d+(?:\.\d+)+[\w.\-]*")


def parse_cna_version(ver: str, item: dict) -> None:
    """Fill item bounds from one CNA 'version' string, which is often prose."""
    v = ver.strip()
    if not v or v.lower() in ("n/a", "unspecified", "unknown", "not specified", "*", "-"):
        item["match_all"] = True
        return
    if v.startswith("<="):
        item.update(version_end=v[2:].strip(), version_end_inclusive=True)
        return
    if v.startswith("<"):
        item.update(version_end=v[1:].strip(), version_end_inclusive=False)
        return
    if VERSION_LIKE.match(v):          # clean version like 9.4.8 or 2.4.49
        item.update(version_start=v, version_end=v,
                    version_start_inclusive=True, version_end_inclusive=True)
        return
    m = PRIOR_RE.search(v)             # "ActiveMQ version prior to 5.15.12"
    if m:
        item.update(version_end=m.group(1), version_end_inclusive=False)
        return
    m = VERSION_TOKEN.search(v)        # any x.y.z inside the prose
    if m:
        item.update(version_end=m.group(0), version_end_inclusive=False)
        item["source_note"] = f"parsed from CNA text: {v[:120]}"
        return
    item["match_all"] = True           # nothing numeric at all -> unknown


def build(cve_doc: dict, cid: str, product_key: str) -> dict:
    p = None
    try:
        from src.products import BY_KEY
        p = BY_KEY.get(product_key)
    except Exception:
        pass
    meta = cve_doc.get("cveMetadata", {})
    rec = R.new_record(cid, "cve_program",
                       url=f"https://www.cve.org/CVERecord?id={cid}",
                       document_title=cid, document_id=cid,
                       published_at=meta.get("datePublished"),
                       updated_at=meta.get("dateUpdated"))
    rec["vulnerability"]["state"] = meta.get("state")
    rec["vulnerability"]["assigning_cna"] = meta.get("assignerShortName")
    if p:
        rec["vulnerability"]["vendor"] = p.name.split(" ")[0]
        rec["vulnerability"]["product"] = p.name
    cna = (cve_doc.get("containers", {}) or {}).get("cna", {}) or {}

    descs = cna.get("descriptions", []) or []
    en = next((d.get("value") for d in descs if d.get("lang", "").startswith("en")), "")
    rec["vulnerability"]["description"] = en or None
    rec["vulnerability"]["title"] = None      # CNA gives no separate title
    rec["source"]["language"] = "en" if en else None

    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            text = (d.get("description") or "").strip()
            if not text:
                continue
            if str(d.get("type", "")).upper() == "CWE" or text.startswith("CWE-"):
                rec["vulnerability"]["cwe"].append(text.split(":")[0].strip())
            else:
                rec["vulnerability"]["vulnerability_type"].append(text[:120])
    rec["vulnerability"]["cwe"] = sorted(set(
        x for x in rec["vulnerability"]["cwe"] if x.startswith("CWE-")))
    rec["vulnerability"]["vulnerability_type"] = sorted(set(
        rec["vulnerability"]["vulnerability_type"]))[:6]

    for key, ver in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"),
                     ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")):
        m = cna.get("metrics", []) or []
        for e in m:
            d = e.get(key)
            if d and d.get("baseScore") is not None:
                rec["severity"]["cvss"].append({
                    "version": ver, "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity"),
                    "vector": d.get("vectorString"),
                    "source": meta.get("assignerShortName"), "type": "CNA"})
    top = rec["severity"]["cvss"][0] if rec["severity"]["cvss"] else None
    if top:
        rec["severity"]["severity"] = (top.get("severity")
                                       or R.severity_from_score(top["score"]))

    for aff in cna.get("affected", []) or []:
        vendor, product = aff.get("vendor"), aff.get("product")
        fam = aff.get("collectionURL")
        if product and product.lower() not in JUNK:
            rec["versions"]["package_names"].append(product)
        for ent in aff.get("versions", []) or []:
            status = ent.get("status") or aff.get("defaultStatus") or "affected"
            ver = (ent.get("version") or "").strip()
            item = {"version_start": None, "version_start_inclusive": None,
                    "version_end": None, "version_end_inclusive": None,
                    "status": status, "platform": ent.get("platform"),
                    "package": (f"{vendor}:{product}"
                                if product and product.lower() not in JUNK
                                and vendor and vendor.lower() not in JUNK
                                else (product if product and
                                      product.lower() not in JUNK else None)),
                    "ecosystem": fam,
                    "source_note": ver[:120]}
            if status == "affected":
                parse_cna_version(ver, item)
                rec["versions"]["affected"].append(item)
            elif status == "unaffected":
                parse_cna_version(ver, item)
                rec["versions"]["unaffected"].append(item)
        for rp in aff.get("cpes", []) or []:
            rec["versions"]["affected_configurations"].append(rp)
        if vendor and product:
            rec["vulnerability"].setdefault("product_family", fam)

    for sol in cna.get("solutions", []) or []:
        if sol.get("lang", "").startswith("en"):
            rec["remediation"]["remediation_steps"] = sol.get("value")
    for w in cna.get("workarounds", []) or []:
        if w.get("lang", "").startswith("en"):
            rec["remediation"]["workarounds"].append(w.get("value"))
    for c in cna.get("credits", []) or []:
        rec["metadata"]["notes"] = (rec["metadata"]["notes"] or "") + \
            f"credits: {c.get('value')}; "[:200]
    for r in cna.get("references", []) or []:
        rec["references"].append({"title": r.get("name"), "url": r.get("url"),
                                  "source": "CNA", "type": None})
    rec["tags"] = ["cve.org", "cna"]
    rec["metadata"]["raw_data"] = cna
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()}

    cves = known_cves(only)
    ids = sorted(cves)
    if args.limit:
        ids = ids[:args.limit]
    http = Http(cache_dir=config.RAW_DIR / "cveorg", min_interval=0.15)
    counts: dict[str, dict] = {}
    missing = 0
    for i, cid in enumerate(ids):
        try:
            doc = http.get(path_for(cid), cache_key=f"{cid}.json", retries=2)
        except RuntimeError:
            missing += 1
            continue
        if not isinstance(doc, dict) or "containers" not in doc:
            missing += 1
            continue
        prod = cves[cid]
        rec = build(doc, cid, prod)
        R.save_record(prod, rec)
        m = counts.setdefault(prod, {}).setdefault(
            "cve_program", {"records": 0, "url": "https://www.cve.org/CVERecord"})
        m["records"] += 1
        if (i + 1) % 200 == 0:
            print(f"[cveorg] {i + 1}/{len(ids)}", flush=True)
    for prod, sources in counts.items():
        R.finalize(prod, sources)
    print(f"[cveorg] saved {sum(s.get('cve_program', {}).get('records', 0) for s in counts.values())}"
          f" records, missing {missing}")


if __name__ == "__main__":
    main()
