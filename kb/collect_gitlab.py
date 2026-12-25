"""GitLab publishes one structured JSON per CVE in the official cves repo.

GET /api/v4/projects/gitlab-org%2Fcves/repository/tree?path=<year>  -> file list
GET .../repository/files/<path>/raw?ref=master                      -> record

Fields: description, severity, versions (fixed_version / affected range),
patch links. Perfect structured vendor data for GitLab.

Usage: python -m kb.collect_gitlab
"""
from __future__ import annotations

import json

from core import config
from core.http import Http
from kb import records as R

API = "https://gitlab.com/api/v4/projects/gitlab-org%2Fcves/repository"
SEV_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
           "LOW": "LOW"}


def gitlab_record(doc: dict, year: str, name: str) -> dict | None:
    cid = doc.get("id") or name.replace(".json", "")
    rec = R.new_record(
        cid, "gitlab_advisory",
        url=f"https://gitlab.com/gitlab-org/cves/blob/master/{year}/{name}",
        document_title=f"{cid} GitLab advisory", document_id=cid,
        published_at=doc.get("publication_date"), updated_at=doc.get("created_at"))
    v = rec["vulnerability"]
    v["title"] = doc.get("title")
    v["description"] = doc.get("description")
    v["vendor"] = "GitLab"
    v["product"] = "GitLab CE/EE"
    sev = (doc.get("severity") or "").upper() or None
    rec["severity"]["severity"] = SEV_MAP.get(sev)
    cv = doc.get("cvss") or {}
    if cv.get("cvss_score") is not None:
        rec["severity"]["cvss"].append({
            "version": str(cv.get("cvss_version") or "3.1"),
            "score": cv.get("cvss_score"), "severity": sev,
            "vector": cv.get("vector"), "source": "GitLab", "type": "Primary"})
    for ver in doc.get("versions", []) or []:
        status = ver.get("status")
        fixed = ver.get("fixed_version")
        introduced = ver.get("introduced_version")
        last = ver.get("last_affected_version")
        if fixed:
            rec["versions"]["fixed"].append({
                "package": None, "version": fixed,
                "platform": ver.get("editions"),
                "source_note": f"GitLab fixed_version ({ver.get('status')})"})
            rec["remediation"]["release_versions"].append(fixed)
            rec["remediation"]["patches"].append({
                "patch_id": None, "title": None, "url": None, "commit_hash": None,
                "commit_url": ver.get("commit"), "release_version": fixed,
                "release_date": None, "patch_type": "release", "description": None})
        if status == "affected" and (introduced or last):
            rec["versions"]["affected"].append({
                "version_start": introduced, "version_start_inclusive": True,
                "version_end": last, "version_end_inclusive": True,
                "status": "affected", "platform": ver.get("editions"),
                "package": None, "source_note": f"GitLab {status}"})
    for u in doc.get("advisory_pages", []) or []:
        rec["references"].append({"title": None, "url": u,
                                  "source": "GitLab", "type": None})
    if doc.get("gitlab_issue_id"):
        rec["external_ids"].append(f"gitlab-issue-{doc['gitlab_issue_id']}")
    rec["tags"] = ["gitlab-core"]
    rec["metadata"]["raw_data"] = doc
    return rec


def main():
    http = Http(cache_dir=config.RAW_DIR / "gitlab", min_interval=0.3)
    counts = {"gitlab_advisory": {"records": 0,
                                  "url": "https://gitlab.com/gitlab-org/cves"}}
    years = [str(y) for y in range(2018, 2027)]
    made = 0
    for year in years:
        data = http.get(f"{API}/tree", params={"path": year, "per_page": 1000},
                        cache_key=f"tree_{year}.json")
        if not isinstance(data, list):
            continue
        for entry in data:
            name = entry.get("name", "")
            if not name.startswith("CVE-") or not name.endswith(".json"):
                continue
            fdata = http.get(f"{API}/files/{year}%2F{name}/raw",
                             params={"ref": "master"},
                             cache_key=f"file_{year}_{name}")
            doc = None
            if isinstance(fdata, dict):
                doc = fdata
            elif isinstance(fdata, str):
                try:
                    doc = json.loads(fdata)
                except Exception:
                    doc = None
            if not isinstance(doc, dict):
                continue
            rec = gitlab_record(doc, year, name)
            if rec:
                R.save_record("gitlab", rec)
                made += 1
        print(f"[gitlab] {year}: total {made}", flush=True)
    counts["gitlab_advisory"]["records"] = made
    R.finalize("gitlab", counts)
    print(f"[gitlab] {made} records")


if __name__ == "__main__":
    main()
