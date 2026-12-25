"""Collect CVE records from NVD API 2.0 for the 20 domain products.

NVD constraints: pubStartDate/pubEndDate window <= 120 days; without an API key
the limit is ~5 requests / 30s. Requests are cached on disk, so reruns are cheap.

Usage:
    python -m kb.collect_nvd                # all products
    python -m kb.collect_nvd --only httpd,nginx
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re

from core import config, kb
from core.http import Http
from core.products import PRODUCTS, BY_KEY

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_PARTS = re.compile(r"^cpe:2\.3:([aoh]):([^:]*):([^:]*):([^:]*):")
WINDOW_DAYS = 120


def parse_range(cm: dict) -> dict:
    """Turn one NVD cpeMatch into a serializable version range."""
    crit = cm.get("criteria", "")
    m = CPE_PARTS.match(crit)
    version = m.group(4) if m else None
    out = {
        "criteria": crit,
        "part": m.group(1) if m else None,
        "vendor": m.group(2) if m else None,
        "product": m.group(3) if m else None,
        "version": None if version in ("*", "-", None) else version,
    }
    for k in ("versionStartIncluding", "versionStartExcluding",
              "versionEndIncluding", "versionEndExcluding"):
        if cm.get(k):
            out[k] = cm[k]
    return out


def parse_configs(configurations: list[dict]) -> tuple[list[dict], list[str]]:
    """Return (ranges, constraints).

    ranges: one entry per vulnerable cpeMatch.
    constraints: AND-node criteria that must ALSO be present (e.g. mod_cgi),
                 kept as raw criteria strings; these become preconditions.
    """
    ranges: list[dict] = []
    constraints: list[str] = []
    for cfg in configurations or []:
        for node in cfg.get("nodes", []) or []:
            collect(node, ranges, constraints, is_root=True)
    return ranges, constraints


def collect(node: dict, ranges: list[dict], constraints: list[str], is_root=False):
    matches = [cm for cm in node.get("cpeMatch", []) or [] if cm.get("vulnerable")]
    if is_root or node.get("negate") is False:
        for cm in matches:
            ranges.append(parse_range(cm))
    if node.get("negate"):
        for cm in node.get("cpeMatch", []) or []:
            constraints.append(cm.get("criteria", ""))
    for child in node.get("children", []) or []:
        collect(child, ranges, constraints, is_root=False)


def pick_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                     ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        best = next((e for e in entries if e.get("sourceType") == "NVD"), entries[0])
        data = best.get("cvssData", {})
        score = data.get("baseScore")
        if score is not None:
            return float(score), data.get("vectorString"), f"NVD {ver}"
    return None, None, None


def date_windows(start: dt.date, end: dt.date, days: int = WINDOW_DAYS):
    cur = start
    while cur <= end:
        stop = min(cur + dt.timedelta(days=days - 1), end)
        yield cur, stop
        cur = stop + dt.timedelta(days=1)


def fetch_window(http: Http, criteria: str, s: dt.date, e: dt.date) -> list[dict]:
    out, start_index, total = [], 0, None
    while total is None or start_index < total:
        data = http.get(NVD, params={
            "virtualMatchString": criteria,
            "pubStartDate": f"{s.isoformat()}T00:00:00.000",
            "pubEndDate": f"{e.isoformat()}T23:59:59.999",
            "resultsPerPage": 2000,
            "startIndex": start_index,
        }, cache_key=f"nvd_{re.sub(r'[^a-z0-9]+', '_', criteria.lower())}_"
                      f"{s}_{e}_{start_index}.json")
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", [])
        out.extend(vulns)
        start_index += len(vulns)
        if not vulns:
            break
    return out


def store(con, vuln: dict, product_key: str):
    cve = vuln["cve"]
    cid = cve["id"]
    desc = next((d["value"] for d in cve.get("descriptions", [])
                 if d.get("lang") == "en"), "")
    score, vector, src = pick_cvss(cve.get("metrics", {}))
    ranges, constraints = parse_configs(cve.get("configurations", []))
    for c in constraints:
        if c:
            ranges.append({"criteria": c, "constraint": True})
    refs = [{"url": r.get("url"), "tags": r.get("tags", [])}
            for r in cve.get("references", [])]
    kb.upsert_cve(con, kb.CVERecord(
        id=cid, product_key=product_key,
        published=cve.get("published"), modified=cve.get("lastModified"),
        description=desc, cvss=score, cvss_vector=vector, cvss_source=src,
        cpe_matches=ranges, references=refs,
        raw={"configurations": cve.get("configurations", [])},
    ), source="NVD")
    # one doc so the description is retrievable and traceable
    text = f"{cid}\n{desc}\n\nCVSS {score or 'n/a'}\n\n" + \
           "\n".join(f"Reference: {r['url']} ({', '.join(r['tags'])})" for r in refs[:12])
    kb.add_doc(con, doc_id=f"nvd:{cid}", source="NVD",
               url=f"https://nvd.nist.gov/vuln/detail/{cid}",
               title=f"{cid} {desc[:80]}", text=text, product_key=product_key,
               cve_ids=[cid])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma list of product keys")
    ap.add_argument("--since", default="2018-01-01")
    ap.add_argument("--until", default=dt.date.today().isoformat())
    args = ap.parse_args()

    con = kb.connect()
    http = Http(cache_dir=config.RAW_DIR / "nvd", min_interval=6.2)
    wanted = [BY_KEY[k] for k in args.only.split(",") if k.strip()] if args.only else PRODUCTS
    start = dt.date.fromisoformat(args.since)
    end = dt.date.fromisoformat(args.until)

    for p in wanted:
        done_before = kb.get_meta(con, f"nvd_done:{p.key}", False)
        if done_before:
            print(f"[nvd] {p.key}: already done, skip")
            continue
        seen: set[str] = set()
        total = 0
        for criteria in p.cpe_criteria:
            for s, e in date_windows(start, end):
                try:
                    vulns = fetch_window(http, criteria, s, e)
                except RuntimeError as ex:
                    print(f"[nvd] {p.key} {s}..{e} FAILED {ex}")
                    continue
                for v in vulns:
                    if v["cve"]["id"] in seen:
                        continue
                    seen.add(v["cve"]["id"])
                    store(con, v, p.key)
                    total += 1
                con.commit()
            print(f"[nvd] {p.key}: {total} CVEs stored", flush=True)
        kb.set_meta(con, f"nvd_done:{p.key}", True)
        kb.set_meta(con, f"nvd_count:{p.key}", total)
    kb.set_meta(con, "nvd_collected_at", dt.datetime.now().isoformat(timespec="seconds"))
    con.commit()
    print("[nvd] stats:", kb.stats(con))


if __name__ == "__main__":
    main()
