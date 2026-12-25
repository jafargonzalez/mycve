"""Collect CERT/CC (kb.cert.org) and CERT-EU advisories for CVEs we know.

These are independent analyst sources: they add affected-product lists,
workarounds and technical detail. A record is created ONLY for a CVE that
already exists in the dataset and maps to one of the 20 products, so we do
not pollute the corpus with out-of-domain CVEs.

CERT/CC: search by PRODUCT KEYWORD (site search returns advisory ids),
         fetch each advisory page, keep CVEs that intersect our dataset.
         (Per-CVE queries are hopeless: CERT/CC holds ~1200 bulletins total.)
CERT-EU: listing /publications/security-advisories/ -> per-advisory pages.

Usage: python -m kb.collect_cert [--cc-only|--eu-only] [--max 300]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re

from bs4 import BeautifulSoup

from core import config
from core.http import Http
from kb import records as R
from kb.records import DATASET_DIR

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


def known_cves() -> dict[str, str]:
    """cve_id -> product for mapped CVEs already in the dataset."""
    out: dict[str, str] = {}
    for folder in DATASET_DIR.glob("*"):
        if not folder.is_dir() or folder.name == "unmapped":
            continue
        for p in folder.glob("*__*__*.json"):
            try:
                cid = json.loads(p.read_text(encoding="utf-8")).get("cve_id")
                if cid:
                    out.setdefault(cid, folder.name)
            except Exception:
                pass
    return out


def textify(html: str) -> tuple[str, str, list[tuple[str, str]]]:
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    title = (soup.title.get_text(strip=True) if soup.title else "")[:200]
    text = re.sub(r"\n{3,}", "\n\n", soup.get_text("\n"))
    links = [(a.get_text(" ", strip=True)[:100], a["href"])
             for a in soup.find_all("a", href=True)]
    return title, text, links


def context_around(text: str, cve: str, window: int = 1800) -> str:
    out = []
    for m in re.finditer(re.escape(cve), text):
        out.append(text[max(0, m.start() - 800):m.end() + window])
    return "\n---\n".join(out[:2]) if out else text[:3000]


def make_record(cve: str, product: str, source: str, url: str, title: str,
                text: str, doc_id: str) -> dict:
    rec = R.new_record(cve, source, url=url, document_title=title or doc_id,
                       document_id=doc_id,
                       updated_at=dt.datetime.now(dt.timezone.utc).isoformat(
                           timespec="seconds"))
    ctx = context_around(text, cve)
    v = rec["vulnerability"]
    v["title"] = (title or "")[:160] or None
    v["description"] = re.sub(r"\s+", " ", ctx)[:1800]
    v["cwe"] = sorted(set(re.findall(r"CWE-\d+", ctx)))
    # affected product / vendor lines typical of CERT formatting
    prods = re.findall(r"(?:Vendor|Vendor status)\s*:\s*([^\n]{3,120})", ctx)
    rec["versions"]["affected_platforms"] = [p.strip() for p in prods[:30]]
    for line in ctx.split("\n"):
        low = line.lower()
        if any(k in low for k in ("workaround", "mitigation", "solution:")):
            rec["remediation"]["mitigations"].append(re.sub(r"\s+", " ", line)[:400])
        if "fixed" in low or "updated" in low:
            m = re.search(r"(\d+(?:\.\d+){1,4})", line)
            if m:
                rec["versions"]["fixed"].append(
                    {"package": None, "version": m.group(1), "platform": None,
                     "source_note": re.sub(r"\s+", " ", line)[:120]})
    rec["attack"]["technical_details"] = ctx[:3000] or None
    for u in set(CVE_RE.findall(ctx)) - {cve}:
        rec["related_cves"].append(u)
    rec["tags"] = ["cert", source]
    rec["metadata"]["raw_text"] = ctx[:6000]
    rec["metadata"]["extraction_confidence"] = "regex"
    return rec


CC_QUERIES = [
    ("openssh", "openssh"), ("httpd", "apache httpd"), ("nginx", "nginx"),
    ("tomcat", "tomcat"), ("confluence", "confluence"), ("jira", "jira"),
    ("jenkins", "jenkins"), ("gitlab", "gitlab"), ("teamcity", "teamcity"),
    ("grafana", "grafana"), ("activemq", "activemq"), ("fortios", "fortinet"),
    ("netscaler", "netscaler citrix"), ("ivanti-ics", "ivanti pulse secure"),
    ("panos", "palo alto pan-os"), ("bigip", "f5 big-ip"),
    ("wordpress", "wordpress"), ("drupal", "drupal"), ("joomla", "joomla"),
    ("exchange", "microsoft exchange"),
]


def collect_cc(http: Http, cves: dict[str, str], max_items: int) -> dict:
    """Search CERT/CC by product keyword, then harvest CVEs from each hit."""
    counts: dict[str, dict] = {}
    made = 0
    for product_key, term in CC_QUERIES:
        r = http.get_raw("https://kb.cert.org/vuls/search/",
                         params={"q": term},
                         cache_key="cc_s_" + hashlib.sha1(
                             term.encode()).hexdigest()[:10] + ".html")
        ids: list[str] = []
        if r:
            ids = list(dict.fromkeys(re.findall(r"/vuls/id/(\d+)", r)))[:12]
        hits_here = 0
        for vid in ids:
            page = http.get_raw(f"https://kb.cert.org/vuls/id/{vid}/",
                                cache_key=f"cc_v_{vid}.html")
            if not page:
                continue
            title, text, _ = textify(page)
            found = sorted(set(CVE_RE.findall(text)) & set(cves))
            for cid in found:
                prod = cves[cid]
                rec = make_record(cid, prod, "cert_cc",
                                  f"https://kb.cert.org/vuls/id/{vid}/",
                                  title, text, f"VU#{vid}")
                R.save_record(prod, rec)
                m = counts.setdefault(prod, {}).setdefault(
                    "cert_cc", {"records": 0,
                                "url": "https://kb.cert.org/vuls/"})
                m["records"] += 1
                made += 1
                hits_here += 1
            if made >= max_items:
                break
        print(f"[certcc] '{term}': {len(ids)} bulletins, {hits_here} records",
              flush=True)
        if made >= max_items:
            break
    return counts


def collect_eu(http: Http, cves: dict[str, str], max_pages: int) -> dict:
    counts: dict[str, dict] = {}
    index = http.get_raw("https://www.cert.europa.eu/publications/security-advisories/",
                         cache_key="eu_index.html")
    if not index:
        return {}
    _, _, links = textify(index)
    hrefs = [l[1] for l in links if re.search(r"/security-advisories/\d{4}-\d{3}/", l[1])]
    made = 0
    for href in hrefs[:max_pages]:
        url = href if href.startswith("http") else \
            "https://www.cert.europa.eu" + href
        doc_id = url.rstrip("/").rsplit("/", 1)[-1]
        page = http.get_raw(url, cache_key=f"eu_{doc_id}.html")
        if not page:
            continue
        title, text, _ = textify(page)
        for cid in sorted(set(CVE_RE.findall(text))):
            prod = cves.get(cid)
            if not prod:
                continue      # out of domain -> skip
            rec = make_record(cid, prod, "cert_eu", url, title, text, doc_id)
            R.save_record(prod, rec)
            m = counts.setdefault(prod, {}).setdefault(
                "cert_eu", {"records": 0,
                            "url": "https://www.cert.europa.eu/publications/"
                                   "security-advisories/"})
            m["records"] += 1
            made += 1
    print(f"[certeu] {len(hrefs[:max_pages])} pages, {made} records")
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cc-only", action="store_true")
    ap.add_argument("--eu-only", action="store_true")
    ap.add_argument("--max", type=int, default=400)
    args = ap.parse_args()

    http = Http(cache_dir=config.RAW_DIR / "cert", min_interval=1.2)
    cves = known_cves()
    print(f"[cert] matching against {len(cves)} known CVEs")
    all_counts: dict[str, dict] = {}
    if not args.eu_only:
        for prod, src in collect_cc(http, cves, args.max).items():
            all_counts.setdefault(prod, {}).update(src)
    if not args.cc_only:
        for prod, src in collect_eu(http, cves, 120).items():
            all_counts.setdefault(prod, {}).update(src)
    for prod, sources in all_counts.items():
        R.finalize(prod, sources)
    print("[cert] done:", {p: sum(s.get("records", 0) for s in src.values())
                           for p, src in all_counts.items()})


if __name__ == "__main__":
    main()
