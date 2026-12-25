"""Collect Ubuntu CVE tracker statuses for the apt source packages of our products.

This is the backport ground truth: for every CVE touching e.g. `openssh`,
Ubuntu records per-release status (`released` + fixed package version like
1:8.9p1-3ubuntu0.10, `not-affected`, `DNE`, ...) without changing upstream
version numbers.

Writes rows into distro_status(cve_id, 'ubuntu', <codename>, pkg, status, fixed).

Usage: python -m kb.collect_ubuntu
"""
from __future__ import annotations

import argparse
import datetime as dt
import json

from core import config, kb
from core.http import Http
from core.products import PRODUCTS

LIST_URL = "https://ubuntu.com/security/cves.json"
DETAIL_URL = "https://ubuntu.com/security/cves/{cid}.json"


def save_statuses(con, cve: dict):
    cid = cve["id"]
    for pkg in cve.get("packages", []):
        pkg_name = pkg.get("name", "")
        for s in pkg.get("statuses", []):
            rel = s.get("release_codename", "")
            status = s.get("status", "")
            desc = (s.get("description") or "").strip()
            fixed = desc if status == "released" and desc[:1].isalnum() else None
            notes = cve.get("notes") or ""
            if not isinstance(notes, str):
                notes = json.dumps(notes, ensure_ascii=False)
            con.execute(
                "INSERT OR REPLACE INTO distro_status"
                "(cve_id,distro,release,src_package,status,fixed_version,note)"
                " VALUES(?,?,?,?,?,?,?)",
                (cid, "ubuntu", rel, pkg_name, status, fixed, notes[:400]))
    # one doc per CVE so tracker text is retrievable/traceable
    lines = [f"{cid}: {cve.get('description', '')[:800]}"]
    for pkg in cve.get("packages", []):
        lines.append(f"\nPackage {pkg['name']} (Ubuntu):")
        for s in pkg.get("statuses", []):
            d = f" -> {s['description']}" if s.get("description") else ""
            lines.append(f"  {s.get('release_codename')}: {s.get('status')}{d}")
    kb.add_doc(con, doc_id=f"ubuntu:{cid}", source="Ubuntu Security Tracker",
               url=f"https://ubuntu.com/security/{cid}",
               title=f"{cid} Ubuntu status",
               text="\n".join(lines), cve_ids=[cid])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma list of product keys")
    args = ap.parse_args()

    con = kb.connect()
    http = Http(cache_dir=config.RAW_DIR / "ubuntu", min_interval=0.7)
    wanted = {k.strip() for k in args.only.split(",") if k.strip()}

    for p in PRODUCTS:
        if wanted and p.key not in wanted:
            continue
        for pkg in p.apt_source_packages:
            offset, total, stored = 0, 1, 0
            while offset < total:
                data = http.get(LIST_URL, params={"package": pkg, "limit": 20,
                                                  "offset": offset},
                                cache_key=f"ucl_{pkg}_{offset}.json")
                if not isinstance(data, dict):
                    break
                total = data.get("total_results", 0)
                batch = data.get("cves", [])
                if not batch:
                    break
                for cve in batch:
                    save_statuses(con, cve)
                    stored += 1
                offset += len(batch)
                con.commit()
                print(f"[ubuntu] {pkg}: {offset}/{total}", flush=True)
            kb.set_meta(con, f"ubuntu_count:{pkg}", stored)
    kb.set_meta(con, "ubuntu_collected_at",
                dt.datetime.now().isoformat(timespec="seconds"))
    con.commit()
    print("[ubuntu] stats:", kb.stats(con))


if __name__ == "__main__":
    main()
