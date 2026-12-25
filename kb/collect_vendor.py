"""Crawl vendor / CERT advisory pages and emit one JSON record per (CVE x source).

Generic approach (simple on purpose):
 1. fetch a seed page -> readable text + all links;
 2. find CVE ids on the page; links that look like individual advisories are
    followed (bounded) and parsed the same way;
 3. from the advisory text around each CVE id we extract: fixed versions
    ("fixed in 7.13.5", "versions prior to 2.4.50", range tables), patch/KB
    links, CWE mentions;
 4. save a record with product/vendor set + raw_text preserved.

All fetched HTML is cached under data/raw/vendor/, so reruns are free.

Usage: python -m kb.collect_vendor --only jenkins,confluence
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import re

from bs4 import BeautifulSoup

from core import config
from core.http import Http
from core.products import PRODUCTS, BY_KEY
from kb import records as R

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
VERSION = r"\d+(?:\.\d+){1,4}"
FIX_PATTERNS = [
    # "fixed in 7.13.5", "fixed in version 10.0.2", "upgraded to 2.4.50"
    re.compile(rf"(?:fixed|patched|resolved|upgraded|updated|corrected)\s+(?:in|to)\s+"
               rf"(?:version\s+)?({VERSION})", re.I),
    # "versions before/prior to 2.4.50 are affected", "before 7.4.3"
    re.compile(rf"(?:versions?\s+)?(?:before|prior to|older than|less than)\s+({VERSION})", re.I),
    # "affects 9.0 before 9.4.8", "affected: 2.4.0 through 2.4.49"
    re.compile(rf"affect\w*\s+(?:from\s+)?({VERSION})\s+(?:before|through|up to)\s+({VERSION})", re.I),
    # "in 2.132.0 and earlier", "13.1-48.47 and earlier"
    re.compile(rf"(?:from\s+)?({VERSION})\s+(?:and (?:earlier|below)|through)\s*", re.I),
]
CWE_RE = re.compile(r"CWE-\d+")
# common advisory phrasings for vulnerable/fixed version info
AFFECT_PATTERNS = [
    # nginx style: "Vulnerable: nginx/Windows 0.7.52-0.8.32"
    re.compile(rf"[Vv]ulnerable:?\s*(?:[A-Za-z][A-Za-z/_-]*\s+)?({VERSION})\s*-\s*({VERSION})"),
    # "Vulnerable: 2.4.0 through 2.4.49" / "affects ... through"
    re.compile(rf"[Vv]ulnerable:?\s*(?:[A-Za-z][A-Za-z/_-]*\s+)?({VERSION})\s+"
               rf"(?:through|up to|to)\s+({VERSION})"),
    # "affects A before/through B"
    re.compile(rf"affect\w*\s+(?:from\s+)?({VERSION})\s+(?:before|through|up to)\s+({VERSION})"),
    # "X and earlier / X and below"
    re.compile(rf"({VERSION})\s+and\s+(?:earlier|below)"),
]
FIX_PATTERNS = [
    # "fixed in 7.13.5", "fixed in version 10.0.2", "upgraded to 2.4.50"
    re.compile(rf"(?:fixed|patched|resolved|upgraded|updated|corrected)\s+(?:in|to)\s+"
               rf"(?:version\s+)?({VERSION})", re.I),
    # "versions before/prior to 2.4.50 are affected", "before 7.4.3"
    re.compile(rf"(?:versions?\s+)?(?:before|prior to|older than|less than)\s+({VERSION})", re.I),
    # nginx style: "Not vulnerable: 0.8.33+, 0.7.65+"
    re.compile(rf"[Nn]ot\s+vulnerable:?\s*((?:{VERSION})\+(?:\s*,?\s*(?:{VERSION})\+)*)"),
    # "fixed version 3.3.2", "remediated in 9.4.8", "upgrade to 13.1.49"
    re.compile(rf"(?:fixed|secure|unaffected)\s+version:?\s+({VERSION})", re.I),
]
# links that look like one advisory (not index/blog/product pages)
ADVISORY_LINK = re.compile(
    r"(advisory|advisories|security|bulletin|psirt|ksirt|vulnerabilit|cve-|"
    r"security-advis|SA\d|FNVA|K\d{6,}|GHSA-)", re.I)
SKIP_LINK = re.compile(
    r"(login|signin|cart|pricing|/tags/|/category/|\.json(\?|$)|\.xml(\?|$)|\.rss|"
    r"\.pdf(\?|$)|twitter|linkedin|facebook|youtube|instagram|pinterest|"
    r"support\.paloaltonetworks\.com|javascript:|#)", re.I)


def html_to_text(html: str) -> tuple[str, str, list[tuple[str, str]]]:
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript", "svg", "nav", "footer", "header"]):
        tag.decompose()
    title = (soup.title.get_text(strip=True) if soup.title else "")[:200]
    text = re.sub(r"\n{3,}", "\n\n", soup.get_text("\n"))
    links = []
    for a in soup.find_all("a", href=True):
        t = a.get_text(" ", strip=True)[:120]
        links.append((t, a["href"]))
    return title, text, links


def absolur(base: str, href: str) -> str:
    from urllib.parse import urljoin
    return urljoin(base, href)


def context_around(text: str, cve: str, window: int = 2500) -> str:
    """Slice the advisory section that belongs to this CVE.

    Forward slice from the CVE id to the next advisory header, plus up to a
    few preceding lines that hold the section title (skipping 'Advisory',
    'Severity: ...' and link fragments).
    """
    header = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|CORE-\d{4}-\d{4}|SA\d{5,}|"
                        r"FNVA-\d+|K\d{6,}|GHSA-[a-z0-9-]{19})\b")
    noise = re.compile(r"^(advisory|severity:|cve|ksirt|psirt|patch|pgp|https?|$)", re.I)
    out = []
    for m in re.finditer(re.escape(cve), text):
        nxt = header.search(text, m.end())
        stop = min(len(text), nxt.start() if nxt else m.end() + window)
        stop = min(stop, m.end() + window)
        # walk back up to 4 lines for a title-ish line
        head = ""
        pos = m.start()
        for _ in range(4):
            ls = text.rfind("\n", 0, pos)
            if ls < 0:
                break
            line = text[ls + 1:pos].strip()
            if line and not noise.match(line) and not re.search(VERSION, line):
                head = line
                break
            pos = ls if ls >= 0 else 0
        chunk = (head + "\n" if head else "") + text[m.start():stop].strip()
        out.append(chunk[:8000])
    return "\n---\n".join(out[:3]) if out else text[:3000]


def extract_versions(ctx: str) -> tuple[list[dict], list[dict]]:
    """Return (affected_ranges, fixed_versions) found near the CVE mention."""
    affected, fixed = [], []

    def add_fix(ver: str, note: str):
        fixed.append({"package": None, "version": ver, "platform": None,
                      "source_note": note[:120]})

    for pat in FIX_PATTERNS[:2]:          # "fixed in X", "before X" -> fix version
        for m in pat.finditer(ctx):
            add_fix(m.group(1), m.group(0))
    for m in FIX_PATTERNS[2].finditer(ctx):   # "Not vulnerable: A+, B+"
        for ver in re.findall(rf"{VERSION}\+", m.group(1)):
            add_fix(ver.rstrip("+"), m.group(0))
    for m in FIX_PATTERNS[3].finditer(ctx):   # "fixed version X"
        add_fix(m.group(1), m.group(0))

    for pat in AFFECT_PATTERNS[:3]:       # two-bound ranges
        for m in pat.finditer(ctx):
            affected.append({
                "version_start": m.group(1), "version_start_inclusive": True,
                "version_end": m.group(2), "version_end_inclusive": True,
                "status": "affected", "platform": None, "package": None,
                "source_note": m.group(0)[:120]})
    for m in AFFECT_PATTERNS[3].finditer(ctx):   # "A and earlier"
        affected.append({
            "version_start": None, "version_start_inclusive": None,
            "version_end": m.group(1), "version_end_inclusive": True,
            "status": "affected", "platform": None, "package": None,
            "source_note": m.group(0)[:120]})

    def uniq(items, key):
        seen, out = set(), []
        for it in items:
            k = key(it)
            if k not in seen:
                seen.add(k)
                out.append(it)
        return out
    return (uniq(affected, lambda x: (x["version_start"], x["version_end"]))[:20],
            uniq(fixed, lambda x: x["version"])[:20])


def make_record(cve: str, product_key: str, source_name: str, url: str,
                title: str, text: str, fetched: str) -> dict:
    p = BY_KEY[product_key]
    rec = R.new_record(cve, source_name, url=url, document_title=title or cve,
                       document_id=title or cve, updated_at=fetched)
    v = rec["vulnerability"]
    v["vendor"] = p.name.split(" ")[0]
    v["product"] = p.name
    ctx = context_around(text, cve)
    # first line of the section is often a human title
    first = ctx.split("\n", 1)[0].strip()
    if first and first != cve and not first.startswith(cve) and len(first) < 160:
        v["title"] = first
    # description = first non-trivial slice mentioning the CVE
    para = re.split(r"\n\s*\n", ctx)[0]
    v["description"] = re.sub(r"\s+", " ", para)[:1800]
    v["cwe"] = sorted(set(CWE_RE.findall(ctx)))
    affected, fixed = extract_versions(ctx)
    rec["versions"]["affected"] = affected
    rec["versions"]["fixed"] = fixed
    for f in fixed:
        rec["remediation"]["release_versions"].append(f["version"])
        rec["remediation"]["patches"].append({
            "patch_id": None, "title": None, "url": url, "commit_hash": None,
            "commit_url": None, "release_version": f["version"], "release_date": None,
            "patch_type": "advisory", "description": f["source_note"]})
    rec["tags"] = ["vendor_advisory", product_key]
    rec["metadata"]["raw_text"] = ctx[:6000]
    rec["metadata"]["extraction_confidence"] = "regex"
    return rec


def harvest_links(url: str, links: list[tuple[str, str]]) -> list[str]:
    out = []
    for t, href in links:
        if href.startswith(("mailto:", "tel:", "javascript:")) or "#" in href[-40:]:
            continue
        if SKIP_LINK.search(href):
            continue
        full = absolur(url, href)
        if not full.startswith("http"):
            continue
        if ADVISORY_LINK.search(href) or ADVISORY_LINK.search(t):
            out.append(full)
    return list(dict.fromkeys(out))


def crawl_product(http: Http, product_key: str, seeds: list[tuple[str, str]],
                  max_pages: int, max_depth: int) -> dict:
    """seeds: [(source_name, url)]. Returns counts per source."""
    counts: dict[str, dict] = {}
    fetched_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    seen_urls: set[str] = set()
    for source_name, seed in seeds:
        queue: list[tuple[str, int, bool]] = [(seed, 0, True)]
        pages = 0
        while queue and pages < max_pages:
            url, depth, is_seed = queue.pop(0)
            if url in seen_urls or (SKIP_LINK.search(url) and not is_seed):
                continue
            seen_urls.add(url)
            key = hashlib.sha1(url.encode()).hexdigest()[:16] + ".html"
            raw = http.get_raw(url, cache_key=f"vendor_{key}")
            if raw is None:
                continue
            title, text, links = html_to_text(raw)
            pages += 1
            found = sorted(set(CVE_RE.findall(text)))
            for cve in found:
                rec = make_record(cve, product_key, source_name, url, title,
                                  text, fetched_at)
                R.save_record(product_key, rec)
                m = counts.setdefault(source_name, {"records": 0, "pages": 0,
                                                    "urls": []})
                m["records"] += 1
                if url not in m["urls"]:
                    m["urls"].append(url)
            if depth < max_depth:
                queue.extend((l, depth + 1) for l in harvest_links(url, links)
                             if l not in seen_urls)
            counts.setdefault(source_name, {"records": 0, "pages": 0, "urls": []})
            counts[source_name]["pages"] = pages
            counts[source_name]["url"] = seed
        print(f"[vendor] {product_key}/{source_name}: {pages} pages, "
              f"{counts.get(source_name, {}).get('records', 0)} cve-records",
              flush=True)
    return counts


# Seed list: pages that list advisories (will be crawled + followed).
def seeds_for(product_key: str) -> list[tuple[str, str]]:
    s: list[tuple[str, str]] = []
    if product_key == "openssh":
        s = [("openssh_security", "https://www.openssh.com/security.html"),
             ("openssh_releasenotes", "https://www.openssh.com/releasenotes.html")]
    elif product_key == "httpd":
        s = [("apache_httpd_security",
              "https://httpd.apache.org/security/vulnerabilities_24.html")]
    elif product_key == "nginx":
        s = [("nginx_security", "https://nginx.org/en/security_advisories.html")]
    elif product_key == "tomcat":
        s = [("tomcat_security", "https://tomcat.apache.org/security-9.html"),
             ("tomcat_security", "https://tomcat.apache.org/security-10.html")]
    elif product_key in ("confluence", "jira"):
        s = [("atlassian_security", "https://www.atlassian.com/trust/security/advisories"),
             ("atlassian_bulletins",
              "https://confluence.atlassian.com/security/security-advisories-bulletins-1236937381.html")]
    elif product_key == "jenkins":
        s = [("jenkins_security", "https://www.jenkins.io/security/advisories/")]
    elif product_key == "gitlab":
        s = [("gitlab_patches", "https://about.gitlab.com/releases/patches/")]
    elif product_key == "teamcity":
        s = [("jetbrains_security", "https://www.jetbrains.com/privacy-security/"
                                    "issues-fixed/")]
    elif product_key == "grafana":
        s = [("grafana_security", "https://grafana.com/security/security-advisories/")]
    elif product_key == "activemq":
        s = [("activemq_security", "https://activemq.apache.org/security-notices")]
    elif product_key == "fortios":
        s = [("fortiguard_psirt", "https://www.fortiguard.com/psirt")]
    elif product_key == "netscaler":
        s = [("citrix_security", "https://support.citrix.com/securitybulletins")]
    elif product_key == "ivanti-ics":
        s = [("ivanti_advisories", "https://forums.ivanti.com/s/article/"
                                   "Security-Advisory-Index?language=en_US"),
             ("ivanti_blog", "https://www.ivanti.com/blog/topics/security-advisories")]
    elif product_key == "panos":
        s = [("paloalto_security", "https://security.paloaltonetworks.com/")]
    elif product_key == "bigip":
        s = [("f5_security", "https://my.f5.com/manage/s/article/K000130486")]
    elif product_key == "wordpress":
        s = [("wordpress_security", "https://wordpress.org/news/category/security/")]
    elif product_key == "drupal":
        s = [("drupal_security", "https://www.drupal.org/security/advisories")]
    elif product_key == "joomla":
        s = [("joomla_security", "https://developer.joomla.org/security-centre.html")]
    elif product_key == "exchange":
        s = [("msrc", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855")]
    else:
        for u in BY_KEY[product_key].advisory_urls:
            s.append((f"{product_key}_advisory", u))
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma list of product keys")
    ap.add_argument("--max-pages", type=int, default=25)
    ap.add_argument("--max-depth", type=int, default=1)
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()}

    http = Http(cache_dir=config.RAW_DIR / "vendor", min_interval=1.5)
    for p in PRODUCTS:
        if only and p.key not in only:
            continue
        counts = crawl_product(http, p.key, seeds_for(p.key),
                               args.max_pages, args.max_depth)
        if counts:
            R.finalize(p.key, counts)


if __name__ == "__main__":
    main()
