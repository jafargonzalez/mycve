"""Collect additional advisory sources that are not distro package mirrors.

Implemented here:
  cert_eu     CERT-EU yearly archive pages (fills years older than the index)
  atlassian   Atlassian Security Advisories bulletins -> Confluence/Jira pages
  joomla_nvd  fix Joomla NVD coverage via keywordSearch (NVD CPE uses joomla\\!)
  kev_fill    add CISA KEV records for mapped CVEs that are missing one

Usage:
    python -m kb.collect_advisories
    python -m kb.collect_advisories --sources atlassian,cert_eu
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import time
import urllib.parse

from bs4 import BeautifulSoup

from core import config
from kb import records as R
from kb.collect_cert import context_around, make_record, textify
from kb.collect_distros import (
    CVE_RE, RAW, fetch, fetch_many, known_cve_maps,
)
from kb.records import DATASET_DIR

CWE_RE = re.compile(r"CWE-\d+", re.I)


def _total_source_records(product_key: str, source: str) -> int:
    folder = DATASET_DIR / product_key
    if not folder.exists():
        return 0
    return len(list(folder.glob(f"*__{source}.json"))) + len(
        list(folder.glob(f"*__{source}__*.json")))


def _sev_word(text: str) -> str | None:
    low = str(text or "").lower()
    if "critical" in low:
        return "CRITICAL"
    if "high" in low or "important" in low:
        return "HIGH"
    if "moderate" in low or "medium" in low:
        return "MEDIUM"
    if "low" in low:
        return "LOW"
    return None


# ----------------------------------------------------------------- CERT-EU --
def collect_cert_eu(only: set[str] | None = None) -> dict:
    cve_to_product, _ = known_cve_maps()
    relevant_products = {"httpd", "nginx", "openssh", "tomcat", "grafana",
                         "wordpress", "confluence", "jira", "drupal", "joomla",
                         "jenkins", "gitlab", "teamcity", "activemq",
                         "fortios", "netscaler", "ivanti-ics", "panos",
                         "bigip", "exchange"}
    if only:
        relevant_products &= only
    raw = RAW / "cert"
    raw.mkdir(parents=True, exist_ok=True)
    years = range(2011, 2027)
    year_pages = fetch_many(
        [f"https://www.cert.europa.eu/publications/security-advisories/{y}"
         for y in years],
        raw, timeout=45, workers=3)
    candidates: dict[str, dict] = {}
    for y in years:
        url = f"https://www.cert.europa.eu/publications/security-advisories/{y}"
        html = year_pages.get(url)
        if not html:
            continue
        soup = BeautifulSoup(html, "lxml")
        for a in soup.find_all("a", href=True):
            href = str(a.get("href") or "")
            m = re.search(r"/publications/security-advisories/(\d{4}-\d{3})/?$", href)
            if not m:
                continue
            text = re.sub(r"\s+", " ", a.get_text(" ", strip=True))
            cves = sorted(set(CVE_RE.findall(text)))
            if not cves:
                continue
            aid = m.group(1)
            slot = candidates.setdefault(aid, {
                "url": f"https://www.cert.europa.eu/publications/security-advisories/{aid}/",
                "text": text, "cves": set(),
            })
            if len(text) > len(slot["text"]):
                slot["text"] = text
            slot["cves"].update(cves)
    # keep only advisories mentioning a known CVE in our products
    matched: dict[str, dict] = {}
    for aid, slot in candidates.items():
        hit_cves = sorted(c for c in slot["cves"] if cve_to_product.get(c) in relevant_products)
        if hit_cves:
            slot["cves"] = set(hit_cves)
            matched[aid] = slot
    print(f"[cert_eu] {len(candidates)} advisory cards, {len(matched)} matching")
    urls = sorted(slot["url"] for slot in matched.values())
    pages = fetch_many(urls, raw, timeout=45, workers=3)
    counts: dict = {}
    for aid, slot in sorted(matched.items()):
        page = pages.get(slot["url"])
        if not page:
            continue
        title, text, _links = textify(page)
        for cid in sorted(slot["cves"]):
            prod = cve_to_product.get(cid)
            if not prod or (only and prod not in only):
                continue
            rec = make_record(cid, prod, "cert_eu", slot["url"], title, text, aid)
            R.save_record(prod, rec)
            counts.setdefault(prod, {})["cert_eu"] = {
                "records": _total_source_records(prod, "cert_eu"),
                "url": "https://www.cert.europa.eu/publications/security-advisories/",
            }
    print(f"[cert_eu] saved records for {sum(1 for _ in matched)} advisories; "
          f"products: {[(p, v['cert_eu']['records']) for p, v in counts.items()]}")
    return counts


# --------------------------------------------------------------- Atlassian --
def _parse_atlassian_advisory(html: str) -> dict:
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    title = (soup.title.get_text(" ", strip=True) if soup.title else "")[:300]
    out = {"title": title, "summary": "", "release_date": "",
           "affected_products": "", "affected_versions": "",
           "fixed_versions": [], "cves": [], "text": ""}
    for table in soup.find_all("table"):
        for tr in table.find_all("tr"):
            cells = [td.get_text(" ", strip=True) for td in tr.find_all(["td", "th"])]
            if len(cells) < 2:
                continue
            key = cells[0].strip().lower()
            val = " ".join(cells[1:]).strip()
            if key == "summary":
                out["summary"] = val
            elif "advisory release date" in key:
                out["release_date"] = val
            elif "affected products" in key:
                out["affected_products"] = val
            elif "affected versions" in key:
                out["affected_versions"] = val
            elif "fixed versions" in key:
                out["fixed_versions"] = val.split()
            elif "cve id" in key:
                out["cves"] = sorted(set(CVE_RE.findall(val)))
    if not out["cves"]:
        out["cves"] = sorted(set(CVE_RE.findall(soup.get_text(" "))))
    out["text"] = re.sub(r"\s+", " ", soup.get_text(" "))[:8000]
    return out


def collect_atlassian(only: set[str] | None = None) -> dict:
    cve_to_product, _ = known_cve_maps()
    relevant_products = {"confluence", "jira"}
    if only:
        relevant_products &= only
    if not relevant_products:
        return {}
    raw = RAW / "atlassian"
    raw.mkdir(parents=True, exist_ok=True)
    # Bulletins page (cached at data/raw/vendor/atl_test.html from earlier crawl)
    bulletin_cache = RAW / "vendor" / "atl_test.html"
    html = fetch(
        "https://confluence.atlassian.com/security/"
        "security-advisories-bulletins-1236937381.html",
        bulletin_cache, timeout=60)
    if not html:
        print("[atlassian] bulletins page unavailable")
        return {}
    soup = BeautifulSoup(html, "lxml")
    links: dict[str, dict] = {}
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "")
        if not href.startswith("http"):
            href = "https://confluence.atlassian.com" + href if href.startswith("/") else href
        label = " ".join(str(a.get(k) or "") for k in ("data-label", "aria-label"))
        blob = f"{a.get_text(' ', strip=True)} {label}"
        cves = sorted(set(CVE_RE.findall(blob)))
        if not cves:
            continue
        if "confluence" not in href and "jira" not in href and "atlassian" not in href:
            continue
        for cid in cves:
            prod = cve_to_product.get(cid)
            if prod not in relevant_products:
                continue
            slot = links.setdefault(cid, {
                "url": href, "product": prod,
                "label": blob[:300],
                "from_bulletin": True,
            })
    # Also allow cached vendor pages that mention Confluence/Jira CVEs
    # (some older advisories are no longer listed on the bulletins page).
    vendor_cache = RAW / "vendor"
    if vendor_cache.exists():
        for f in sorted(vendor_cache.glob("vendor_*.html")):
            try:
                head = f.read_text(encoding="utf-8", errors="ignore")[:4000]
            except Exception:
                continue
            if "atlassian" not in head.lower() and "confluence" not in head.lower() \
                    and "jira" not in head.lower():
                continue
            try:
                full = f.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            found = set(CVE_RE.findall(full))
            for cid in found:
                prod = cve_to_product.get(cid)
                if prod not in relevant_products or cid in links:
                    continue
                # try canonical URL from page
                m = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)',
                              full, re.I)
                if not m:
                    m = re.search(r'<meta[^>]+property=["\']og:url["\'][^>]+content=["\']([^"\']+)',
                                  full, re.I)
                url = m.group(1) if m else f"https://confluence.atlassian.com/security/{cid}"
                links[cid] = {"url": url, "product": prod, "label": cid,
                              "from_bulletin": False, "file": str(f)}
    print(f"[atlassian] {len(links)} Confluence/Jira CVEs with advisory pages")
    # Fetch live pages (cache by CVE)
    to_fetch = []
    for cid, slot in links.items():
        if slot.get("file"):
            continue
        to_fetch.append(slot["url"])
    pages = fetch_many(sorted(set(to_fetch)), raw, timeout=45, workers=3)
    # Also map fetched URL -> html for cached vendor files
    counts: dict = {}
    saved = 0
    for cid, slot in sorted(links.items()):
        prod = slot["product"]
        if only and prod not in only:
            continue
        html_page = None
        if slot.get("file"):
            try:
                html_page = pathlib.Path(slot["file"]).read_text(
                    encoding="utf-8", errors="ignore")
            except Exception:
                html_page = None
        else:
            html_page = pages.get(slot["url"])
            if not html_page:
                # fallback: fetch by CVE cache file if fetch_many name mismatch
                c = raw / f"{cid}.html"
                if c.exists():
                    html_page = c.read_text(encoding="utf-8", errors="ignore")
        if not html_page:
            continue
        parsed = _parse_atlassian_advisory(html_page)
        cves_on_page = sorted(set(parsed["cves"]) | {cid})
        # only one record per CVE (page can mention multiple CVEs)
        rec_cves = [c for c in cves_on_page
                    if cve_to_product.get(c) == prod]
        if not rec_cves:
            rec_cves = [cid]
        for rc in rec_cves:
            rec = R.new_record(
                rc, "atlassian_security", url=slot["url"],
                document_title=(parsed["title"] or slot["url"])[:300],
                document_id=cid)
            v = rec["vulnerability"]
            v["vendor"] = "Atlassian"
            v["product"] = ("Atlassian Confluence" if prod == "confluence"
                            else "Atlassian Jira")
            v["title"] = (parsed["summary"] or parsed["title"])[:240] or None
            v["description"] = (parsed["summary"] or parsed["title"])[:1800] or None
            v["cwe"] = sorted({c.upper().replace("CWE-0", "CWE-")
                               for c in CWE_RE.findall(parsed["text"])})
            sev = _sev_word(parsed["summary"] + " " + parsed["title"])
            rec["severity"]["severity"] = sev
            platform = (parsed["affected_products"]
                        or ("Atlassian Confluence" if prod == "confluence"
                            else "Atlassian Jira"))[:160]
            fixed_seen: set = set()
            for ver in parsed["fixed_versions"]:
                if CVE_RE.fullmatch(ver):
                    continue
                if not re.match(r"^\d+(?:\.\d+)+", ver):
                    continue
                if (ver, platform) in fixed_seen:
                    continue
                fixed_seen.add((ver, platform))
                rec["versions"]["fixed"].append({
                    "package": None, "version": ver, "platform": platform,
                    "source_note": "Atlassian fixed version",
                })
            rec["versions"]["notes"] = (
                f"Affected products: {parsed['affected_products'][:400]} | "
                f"Affected versions: {parsed['affected_versions'][:800]}"
            )[:1500] or None
            rec["versions"]["affected_platforms"] = [
                p.strip() for p in re.split(r"\s{2,}|;", parsed["affected_products"])
                if p.strip()
            ][:15]
            rec["tags"] = ["atlassian", "vendor-advisory"]
            rec["metadata"]["extraction_confidence"] = "html-table"
            rec["metadata"]["raw_text"] = (
                f"Summary: {parsed['summary']} | Release date: {parsed['release_date']} | "
                f"Affected products: {parsed['affected_products']} | "
                f"Affected versions: {parsed['affected_versions']} | "
                f"Fixed versions: {' '.join(parsed['fixed_versions'])}"
            )[:6000]
            rec["metadata"]["raw_data"] = {
                "source": "Atlassian Security Advisory",
                "cve": rc,
                "url": slot["url"],
                "title": parsed["title"],
                "summary": parsed["summary"],
                "release_date": parsed["release_date"],
                "affected_products": parsed["affected_products"],
                "affected_versions": parsed["affected_versions"],
                "fixed_versions": parsed["fixed_versions"],
                "cves": parsed["cves"],
            }
            R.save_record(prod, rec)
            saved += 1
            counts.setdefault(prod, {})["atlassian_security"] = {
                "records": _total_source_records(prod, "atlassian_security"),
                "url": "https://confluence.atlassian.com/security/security-advisories-bulletins-1236937381.html",
            }
    print(f"[atlassian] saved {saved} records; "
          f"products: {[(p, v['atlassian_security']['records']) for p, v in counts.items()]}")
    return counts


# ---------------------------------------------------------------- Joomla NVD --
def collect_joomla_nvd(only: set[str] | None = None) -> dict:
    if only and "joomla" not in only:
        return {}
    raw_kw = RAW / "nvd_kw"
    raw_kw.mkdir(parents=True, exist_ok=True)
    raw_nvd = RAW / "nvd"
    raw_nvd.mkdir(parents=True, exist_ok=True)
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    vulns: list[dict] = []
    start = 0
    total = None
    while total is None or start < total:
        params = {"keywordSearch": "Joomla", "resultsPerPage": 2000,
                  "startIndex": start}
        url = f"{base}?{urllib.parse.urlencode(params)}"
        cache = raw_kw / f"joomla_{start}.json"
        data = None
        if cache.exists():
            try:
                data = json.loads(cache.read_text(encoding="utf-8"))
            except Exception:
                data = None
        if not isinstance(data, dict):
            data = None
            for attempt in range(3):
                txt = fetch(url, cache, timeout=45)
                if txt:
                    try:
                        data = json.loads(txt)
                        break
                    except Exception:
                        data = None
                time.sleep(6)
        if not isinstance(data, dict):
            print(f"[joomla_nvd] failed at startIndex={start}")
            break
        if total is None:
            total = int(data.get("totalResults") or 0)
        batch = data.get("vulnerabilities") or []
        vulns.extend(batch)
        start += len(batch)
        if not batch:
            break
        if start < (total or 0):
            time.sleep(6)
    filtered: list[dict] = []
    seen: set[str] = set()
    for v in vulns:
        cve = v.get("cve") if isinstance(v, dict) else None
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id") or "")
        if not CVE_RE.fullmatch(cid) or cid in seen:
            continue
        crits = []
        for cfg in cve.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for cm in node.get("cpeMatch") or []:
                    crits.append(str(cm.get("criteria") or ""))
        if not any(re.search(r"cpe:2\.3:a:joomla:", c, re.I) for c in crits):
            continue
        seen.add(cid)
        filtered.append(v)
    pieces = [filtered[i:i + 500] for i in range(0, len(filtered), 500)] or [[]]
    for idx, piece in enumerate(pieces):
        target = raw_nvd / f"nvd_cpe_2_3_a_joomla_joomla_kw_{idx}.json"
        payload = {
            "resultsPerPage": len(piece), "startIndex": 0,
            "totalResults": len(filtered), "format": "NVD_CVE",
            "version": "2.0",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "vulnerabilities": piece,
        }
        target.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    print(f"[joomla_nvd] keyword results {len(vulns)}, joomla-CPE filtered {len(filtered)}")
    from kb.build_records import build_nvd
    counts = build_nvd({"joomla"})
    # total existing nvd records for joomla
    total_nvd = _total_source_records("joomla", "nvd")
    if total_nvd:
        counts = {"joomla": {"nvd": {"records": total_nvd,
                                     "url": "https://nvd.nist.gov/vuln/data-feeds"}}}
    print(f"[joomla_nvd] joomla NVD records: {total_nvd}")
    return counts


# ------------------------------------------------------------------ KEV fill --
def collect_kev_fill(only: set[str] | None = None) -> dict:
    cve_to_product, _ = known_cve_maps()
    path = RAW / "kev" / "kev.json"
    if not path.exists():
        print("[kev_fill] kev.json missing")
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    counts: dict = {}
    totals: dict[str, int] = {}
    added: dict[str, int] = {}

    def kev_product(e: dict, cid: str) -> str | None:
        prod = cve_to_product.get(cid)
        if prod:
            return prod
        vendor = str(e.get("vendorProject") or "").lower()
        product = str(e.get("product") or "").lower()
        blob = f"{vendor} {product}"
        if "atlassian" in blob:
            if "confluence" in blob:
                return "confluence"
            if "jira" in blob:
                return "jira"
        if "joomla" in vendor and not any(k in blob for k in ("page builder", "content editor")):
            return "joomla"
        if "grafana" in vendor:
            return "grafana"
        if "wordpress" in vendor and product.strip() in {"core", "wordpress core"}:
            return "wordpress"
        return None

    for e in data.get("vulnerabilities") or []:
        cid = str(e.get("cveID") or "")
        prod = kev_product(e, cid)
        if not prod or (only and prod not in only):
            continue
        totals[prod] = totals.get(prod, 0) + 1
        folder = DATASET_DIR / prod
        existing = folder / f"{cid}__{prod}__cisa_kev.json"
        if existing.exists():
            continue
        rec = R.new_record(
            cid, "cisa_kev",
            url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            document_title="CISA KEV Catalog", document_id=cid,
            published_at=e.get("dateAdded"),
            updated_at=data.get("dateReleased"))
        rec["vulnerability"]["title"] = e.get("vulnerabilityName")
        rec["vulnerability"]["vendor"] = e.get("vendorProject")
        prod_val = e.get("product")
        rec["vulnerability"]["product"] = (
            ", ".join(map(str, prod_val)) if isinstance(prod_val, list)
            else prod_val)
        rec["exploitation"].update({
            "known_exploited": True, "cisa_kev": True,
            "kev_date_added": e.get("dateAdded"),
            "kev_due_date": e.get("dueDate"),
            "ransomware_use": (str(e.get("knownRansomwareCampaignUse") or "")
                               .strip().lower() == "known"),
            "evidence": [e.get("notes") or ""][:1],
        })
        rec["remediation"]["remediation_steps"] = e.get("requiredAction")
        rec["versions"]["notes"] = e.get("notes")
        rec["tags"] = ["kev"]
        rec["metadata"]["raw_data"] = e
        R.save_record(prod, rec)
        added[prod] = added.get(prod, 0) + 1
    for prod, total in totals.items():
        if added.get(prod):
            counts.setdefault(prod, {})["cisa_kev"] = {
                "records": total,
                "url": "https://raw.githubusercontent.com/cisagov/kev-data",
            }
    print(f"[kev_fill] added {sum(added.values())} missing KEV records: {added}")
    return counts


# -------------------------------------------------------------------- main --
COLLECTORS = {
    "cert_eu": collect_cert_eu,
    "atlassian": collect_atlassian,
    "joomla_nvd": collect_joomla_nvd,
    "kev_fill": collect_kev_fill,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="kev_fill,cert_eu,atlassian,joomla_nvd")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()} or None
    all_counts: dict[str, dict] = {}
    for name in [s.strip() for s in args.sources.split(",") if s.strip()]:
        fn = COLLECTORS.get(name)
        if not fn:
            print(f"[advisory] unknown source: {name}")
            continue
        t0 = time.time()
        counts = fn(only)
        print(f"[advisory] {name} finished in {round(time.time() - t0, 1)}s")
        for prod, sources in counts.items():
            for src, info in sources.items():
                all_counts.setdefault(prod, {})[src] = info
    staged = []
    for prod, sources in sorted(all_counts.items()):
        for src, info in sources.items():
            frozen = dict(info or {})
            # ensure finalize manifest records are current totals
            frozen["records"] = _total_source_records(prod, src)
            staged.append((prod, src, frozen))
    by_prod: dict[str, dict] = {}
    for prod, src, info in staged:
        by_prod.setdefault(prod, {})[src] = info
    for prod, sources in by_prod.items():
        R.finalize(prod, sources)
    print(f"[advisory] finalized {len(by_prod)} products")


if __name__ == "__main__":
    main()
