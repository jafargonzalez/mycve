"""Collect GitHub Security Advisories (GHSA) for our products' ecosystems.

Endpoint that actually works: GET /advisories?ecosystem=<lower>&affects=<pkg>
(the old ?cve_id= query returns an empty list). One record per (CVE x source).

Usage: python -m kb.collect_ghsa [--only jenkins]
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re

from core import config
from core.http import Http
from core.products import PRODUCTS
from kb import records as R

API = "https://api.github.com/advisories"
RANGE_TOKEN = re.compile(r"(<=|>=|<|>|=)\s*([0-9][0-9A-Za-z.\-_+]*)")


def parse_range(spec: str) -> dict:
    """'< 2.555.3' or '>= 2.600.0 < 2.605.1' -> affected entry bounds."""
    out = {"version_start": None, "version_start_inclusive": None,
           "version_end": None, "version_end_inclusive": None,
           "status": "affected", "platform": None, "package": None,
           "source_note": spec[:120]}
    for op, ver in RANGE_TOKEN.findall(spec):
        if op in ("<", "<="):
            out["version_end"], out["version_end_inclusive"] = ver, op == "<="
        else:
            out["version_start"], out["version_start_inclusive"] = ver, op == ">="
    return out


def ghsa_record(a: dict, product_key: str, cve_id: str) -> dict:
    ghsa = a.get("ghsa_id", "")
    rec = R.new_record(
        cve_id, "github_ghsa", url=a.get("html_url"),
        document_title=a.get("summary") or ghsa, document_id=ghsa,
        published_at=a.get("published_at"), updated_at=a.get("updated_at"))
    v = rec["vulnerability"]
    p = next(x for x in PRODUCTS if x.key == product_key)
    v["title"] = a.get("summary")
    v["description"] = (a.get("description") or "")[:4000] or None
    v["vendor"] = p.name.split(" ")[0]
    v["product"] = p.name
    v["cwe"] = [c.get("cwe_id") for c in a.get("cwes", []) or [] if c.get("cwe_id")]
    sev = (a.get("severity") or "").upper() or None
    rec["severity"]["severity"] = sev
    cv = a.get("cvss") or {}
    if cv.get("score"):
        vec = cv.get("vector_string") or ""
        rec["severity"]["cvss"].append({
            "version": vec.split("/")[0].replace("CVSS:", "") or None,
            "score": cv.get("score"), "severity": sev, "vector": vec or None,
            "source": "GitHub", "type": "Primary"})
        for part in vec.split("/"):
            if ":" in part:
                k, val = part.split(":", 1)
                if k == "AV":
                    rec["attack"]["vector"] = val
                elif k == "PR":
                    rec["attack"]["privileges_required"] = val
                elif k == "UI":
                    rec["attack"]["user_interaction"] = val
                elif k == "C":
                    rec["impact"]["confidentiality"] = val
                elif k == "I":
                    rec["impact"]["integrity"] = val
                elif k == "A":
                    rec["impact"]["availability"] = val
    for vuln in a.get("vulnerabilities", []) or []:
        pkg = vuln.get("package") or {}
        if pkg.get("name"):
            rec["versions"]["package_names"].append(pkg["name"])
        spec = vuln.get("vulnerable_version_range")
        if spec:
            entry = parse_range(spec)
            entry["package"] = pkg.get("name")
            entry["platform"] = pkg.get("ecosystem")
            rec["versions"]["affected"].append(entry)
        fixed = vuln.get("first_patched_version")
        if fixed:
            rec["versions"]["fixed"].append({
                "package": pkg.get("name"), "version": fixed,
                "platform": pkg.get("ecosystem"),
                "source_note": "GHSA first_patched_version"})
            rec["remediation"]["release_versions"].append(fixed)
    for url in a.get("references", []) or []:
        if isinstance(url, str):
            rec["references"].append({"title": None, "url": url,
                                      "source": "GitHub", "type": None})
    rec["external_ids"].append(ghsa)
    rec["tags"] = ["ghsa"]
    rec["metadata"]["raw_data"] = a
    return rec


def safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()}

    headers = {"Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN") or ""
    if token:
        headers["Authorization"] = f"Bearer {token}"

    http = Http(cache_dir=config.RAW_DIR / "ghsa", min_interval=1.0)
    total = 0
    for p in PRODUCTS:
        if (only and p.key not in only) or not p.ghsa_ecosystems:
            continue
        counts: dict[str, dict] = {}
        seen: set[str] = set()
        got = 0
        for eco, pkg in p.ghsa_ecosystems:
            page = 1
            while True:
                try:
                    data = http.get(API, params={"ecosystem": eco.lower(),
                                                 "affects": pkg, "per_page": 100,
                                                 "page": page}, headers=headers,
                                    cache_key=f"ghsa_{safe(eco)}_{safe(pkg)}_p{page}.json")
                except RuntimeError as e:
                    print(f"[ghsa] {p.key} {pkg} p{page} failed: {e}")
                    break
                if not isinstance(data, list) or not data:
                    break
                new_ids = [a for a in data if a.get("ghsa_id") and
                           a["ghsa_id"] not in seen]
                for a in new_ids:
                    ghsa = a["ghsa_id"]
                    seen.add(ghsa)
                    got += 1
                    cve_id = a.get("cve_id")
                    if not cve_id:
                        continue   # rule 1: every record must carry a CVE id
                    R.save_record(p.key, ghsa_record(a, p.key, cve_id))
                    m = counts.setdefault("github_ghsa", {"records": 0})
                    m["records"] += 1
                    total += 1
                # the API repeats the same window when deep-paginating:
                # stop when a page brings nothing new
                if len(new_ids) == 0:
                    break
                page += 1
        if counts:
            counts["github_ghsa"]["url"] = API
            R.finalize(p.key, counts)
        print(f"[ghsa] {p.key}: {got} advisories", flush=True)
    print(f"[ghsa] {total} records, done {dt.datetime.now().isoformat(timespec='seconds')}")


if __name__ == "__main__":
    main()
