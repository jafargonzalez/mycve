"""Collect Linux distribution / distro-security records into the universal dataset.

Sources implemented here (all write JSON records via kb.records):
  debian   security-tracker.debian.org JSON (packages -> CVEs -> per-release status)
  redhat   access.redhat.com Hydra REST API (package CVE list + per-CVE JSON)
  suse     www.suse.com/security/cve/<CVE>.html (IPv4-forced HTML tables)
  alpine   secdb.alpinelinux.org/<release>/{main,community}.json (secfixes)
  alma     errata.almalinux.org/{8,9}/errata.json
  amazon   alas.aws.amazon.com/{AL2023,AL2,AL2027}/alas.rss + advisory pages

One record = one (CVE x source x product). Fixed/unaffected package versions are
stored per platform so the agent can show them next to Ubuntu backports without
merging records from different sources.

Usage:
    python -m kb.collect_distros
    python -m kb.collect_distros --sources debian,redhat
    python -m kb.collect_distros --only openssh,httpd
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import pathlib
import re
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any

import requests
from bs4 import BeautifulSoup

from core import config
from core.products import BY_KEY, PRODUCTS
from kb import records as R
from kb.records import DATASET_DIR

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
CWE_RE = re.compile(r"CWE-\d+", re.I)
UA = "Mozilla/5.0 (compatible; cve-assistant/1.0)"
RAW = config.RAW_DIR

# Products whose package names can be found in Linux distro repositories.
DISTRO_PRODUCTS = {"openssh", "httpd", "nginx", "tomcat", "grafana", "wordpress"}

# Expected package base names per source (for filtering package_state / tables).
SUSE_PKG = {"openssh": "openssh", "httpd": "apache2", "nginx": "nginx",
            "tomcat": "tomcat", "grafana": "grafana", "wordpress": "wordpress"}
RPM_PKG = {"openssh": "openssh", "httpd": "httpd", "nginx": "nginx",
           "tomcat": "tomcat", "grafana": "grafana", "wordpress": "wordpress"}


# ------------------------------------------------------------------ network --
def _install_ipv4() -> None:
    """Prefer IPv4 answers (some mirrors hang on broken IPv6 routes)."""
    if getattr(socket, "_cve_ipv4_patched", False):
        return
    orig = socket.getaddrinfo

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):  # type: ignore[override]
        res = orig(host, port, family, type, proto, flags)
        if family in (0, socket.AF_UNSPEC, socket.AF_INET):
            v4 = [r for r in res if r[0] == socket.AF_INET]
            if v4:
                return v4
        return res

    socket.getaddrinfo = getaddrinfo  # type: ignore[assignment]
    socket._cve_ipv4_patched = True  # type: ignore[attr-defined]


_install_ipv4()
_SESSION = requests.Session()
_SESSION.headers.update({
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/120.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
})


def _curl_get(url: str, timeout: int, headers: dict | None = None) -> str | None:
    exe = "curl.exe" if pathlib.Path("C:/Windows/System32/curl.exe").exists() else "curl"
    cmd = [exe, "-4", "-s", "-L", "-m", str(int(timeout)), "-A", UA]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]
    cmd += ["-w", "\n__HTTP_STATUS__%{http_code}", url]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 20)
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    out = proc.stdout.decode("utf-8", errors="ignore")
    if "__HTTP_STATUS__" not in out:
        return None
    body, status = out.rsplit("\n__HTTP_STATUS__", 1)
    if status.strip() != "200":
        return None
    return body


def fetch(url: str, cache_path: pathlib.Path | None = None,
          timeout: int = 40, use_curl: bool = False,
          retry_202: bool = False) -> str | None:
    """GET text with disk cache; IPv4 requests first, curl.exe fallback."""
    if cache_path is not None and cache_path.exists():
        try:
            text = cache_path.read_text(encoding="utf-8", errors="ignore")
            if text.strip():
                return text
        except Exception:
            pass
    text: str | None = None
    if not use_curl:
        attempts = 4 if retry_202 else 1
        for attempt in range(attempts):
            try:
                r = _SESSION.get(url, timeout=timeout)
                if r.status_code == 200:
                    text = r.text
                    break
                if r.status_code in (404, 410):
                    return None
                if r.status_code == 202 and attempt + 1 < attempts:
                    time.sleep(1.2 * (attempt + 1))
                    continue
            except Exception:
                text = None
            if not retry_202:
                break
    if text is None:
        text = _curl_get(url, timeout)
    if text and cache_path is not None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(text, encoding="utf-8")
    return text


def fetch_json(url: str, cache_path: pathlib.Path | None = None,
               timeout: int = 90, use_curl: bool = False) -> Any:
    text = fetch(url, cache_path, timeout=timeout, use_curl=use_curl)
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def fetch_many(urls: list[str], cache_dir: pathlib.Path, timeout: int = 45,
               workers: int = 6, use_curl: bool = False,
               retry_202: bool = False) -> dict[str, str | None]:
    """Fetch URLs in parallel with per-URL cache file (<name>.html)."""
    out: dict[str, str | None] = {}

    def work(url: str):
        cid = url.rstrip("/").rsplit("/", 1)[-1]
        if not cid.lower().endswith(".html"):
            cid = cid + ".html"
        cid = re.sub(r"[^A-Za-z0-9._+-]+", "_", cid)
        return url, fetch(url, cache_dir / cid, timeout=timeout,
                          use_curl=use_curl, retry_202=retry_202)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for url, text in pool.map(work, urls):
            out[url] = text
    return out


# ------------------------------------------------------------------- helpers --
def known_cve_maps() -> tuple[dict[str, str], dict[str, set[str]]]:
    """(cve -> product, product -> set(cves)) from already-saved dataset."""
    cve_to_product: dict[str, str] = {}
    product_cves: dict[str, set[str]] = defaultdict(set)
    for folder in DATASET_DIR.iterdir() if DATASET_DIR.exists() else []:
        if not folder.is_dir() or folder.name == "unmapped":
            continue
        cids: set[str] = set()
        jsonl = folder / "records.jsonl"
        if jsonl.exists():
            for line in jsonl.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    cid = json.loads(line).get("cve_id")
                except Exception:
                    continue
                if cid and CVE_RE.fullmatch(str(cid)):
                    cids.add(str(cid))
        if not cids:
            for p in folder.glob("*__*__*.json"):
                cid = p.stem.split("__")[0]
                if CVE_RE.fullmatch(cid):
                    cids.add(cid)
        for cid in cids:
            cve_to_product.setdefault(cid, folder.name)
            product_cves[folder.name].add(cid)
    return cve_to_product, product_cves


def product_name(product_key: str) -> str:
    p = BY_KEY.get(product_key)
    return p.name if p else product_key


def pkg_matches_product(pkg_name: str, product_key: str,
                        base_map: dict[str, str] | None = None) -> bool:
    """Does an RPM/DEB/SUSE package name belong to this product?"""
    name = (pkg_name or "").strip().lower()
    if not name:
        return False
    if product_key == "tomcat":
        if name == "tomcat-native" or name.startswith("tomcat-native-"):
            return False
        return name == "tomcat" or bool(re.match(r"^tomcat(9|10)?($|-)", name))
    base = (base_map or RPM_PKG).get(product_key)
    if not base:
        return False
    base = base.lower()
    return name == base or name.startswith(base + "-") or name.startswith(base + ".")


def map_pkg_to_product(pkg_name: str, product_keys: set[str],
                       base_map: dict[str, str] | None = None) -> str | None:
    for key in product_keys:
        if pkg_matches_product(pkg_name, key, base_map):
            return key
    return None


def sev_from_redhat(value: str | None) -> str | None:
    v = str(value or "").strip().lower()
    if not v:
        return None
    return {"low": "LOW", "moderate": "MEDIUM", "medium": "MEDIUM",
            "important": "HIGH", "high": "HIGH", "critical": "CRITICAL"}.get(v)


def sev_from_word(value: str | None) -> str | None:
    v = str(value or "").strip().lower()
    if not v:
        return None
    if "critical" in v:
        return "CRITICAL"
    if "important" in v or "high" in v:
        return "HIGH"
    if "moderate" in v or "medium" in v:
        return "MEDIUM"
    if "low" in v:
        return "LOW"
    return None


def add_fixed(rec: dict, package: str | None, version: str | None,
              platform: str | None, note: str,
              seen: set | None = None) -> None:
    if not version:
        return
    version = str(version).strip()
    if not version or version in {"0", "-", "n/a", "none"}:
        return
    key = (package, version, platform)
    if seen is not None:
        if key in seen:
            return
        seen.add(key)
    rec["versions"]["fixed"].append({
        "package": package, "version": version, "platform": platform,
        "source_note": note,
    })


def add_unaffected(rec: dict, package: str | None, platform: str | None,
                   note: str, seen: set | None = None) -> None:
    key = (package, platform, note)
    if seen is not None:
        if key in seen:
            return
        seen.add(key)
    rec["versions"]["unaffected"].append({
        "version_start": None, "version_end": None, "status": "unaffected",
        "platform": platform, "package": package, "source_note": note,
    })


def add_patch(rec: dict, cid: str, url: str, title: str, version: str | None,
              date: str | None = None) -> None:
    rec["remediation"]["patches"].append({
        "patch_id": None, "title": title, "url": url, "commit_hash": None,
        "commit_url": None, "release_version": version, "release_date": date,
        "patch_type": "distro_package", "description": None,
    })


def finish_record(product_key: str, rec: dict, tags: list[str]) -> None:
    rec["tags"] = tags
    rec["metadata"]["extraction_confidence"] = "structured"
    rec["metadata"]["last_verified_at"] = R.utcnow()
    R.save_record(product_key, rec)


def bump(counts: dict, product_key: str, source: str, url: str, n: int = 1) -> None:
    m = counts.setdefault(product_key, {}).setdefault(
        source, {"records": 0, "url": url})
    m["records"] = int(m.get("records", 0)) + n


# ------------------------------------------------------------------ Debian ---
def collect_debian(only: set[str] | None = None) -> dict:
    raw = RAW / "debian" / "debian_tracker.json"
    text = fetch("https://security-tracker.debian.org/tracker/data/json",
                 raw, timeout=240)
    if not text:
        print("[debian] download failed")
        return {}
    data = json.loads(text)
    by_product: dict[str, dict[str, dict[str, dict]]] = defaultdict(
        lambda: defaultdict(dict))
    for p in PRODUCTS:
        if p.key not in DISTRO_PRODUCTS or (only and p.key not in only):
            continue
        for pkg in p.apt_source_packages:
            cves = data.get(pkg)
            if not isinstance(cves, dict):
                continue
            for cid, entry in cves.items():
                if CVE_RE.fullmatch(cid) and isinstance(entry, dict):
                    by_product[p.key][cid][pkg] = entry

    counts: dict = {}
    checked_cves: set[str] = set()
    for product_key, per_cve in sorted(by_product.items()):
        for cid, pkg_entries in sorted(per_cve.items()):
            rec = R.new_record(
                cid, "debian_tracker",
                url=f"https://security-tracker.debian.org/tracker/{cid}",
                document_title=f"{cid} Debian Security Tracker",
                document_id=cid)
            v = rec["vulnerability"]
            v["vendor"] = "Debian"
            v["product"] = product_name(product_key)
            desc = ""
            lines: list[str] = []
            fixed_seen: set = set()
            unaffected_seen: set = set()
            for pkg, entry in sorted(pkg_entries.items()):
                if not desc and entry.get("description"):
                    desc = str(entry["description"])
                pkg_list = rec["versions"]["package_names"]
                if pkg not in pkg_list:
                    pkg_list.append(pkg)
                scope = str(entry.get("scope") or "")
                rels = entry.get("releases") or {}
                for rel, info in sorted(rels.items()):
                    if not isinstance(info, dict):
                        continue
                    status = str(info.get("status") or "unknown").lower()
                    urgency = str(info.get("urgency") or "")
                    repos = info.get("repositories") or {}
                    ver = info.get("fixed_version")
                    if status == "resolved":
                        if not ver or str(ver).strip() in {"0", "", "-", "n/a", "none"}:
                            ver = repos.get(rel) or next(iter(repos.values()), None)
                        if ver:
                            note = "Debian fixed package version"
                            if urgency:
                                note += f" (urgency: {urgency})"
                            add_fixed(rec, pkg, str(ver), rel, note, fixed_seen)
                            add_patch(rec, cid,
                                      f"https://security-tracker.debian.org/tracker/{cid}",
                                      f"Debian {rel} update", str(ver))
                    elif status in {"not-affected"}:
                        add_unaffected(rec, pkg, rel,
                                       f"Debian {rel}: not affected"
                                       + (f" (urgency: {urgency})" if urgency else ""),
                                       unaffected_seen)
                    lines.append(f"  {pkg} | {rel} | {status}"
                                 + (f" | {ver}" if ver else "")
                                 + (f" | urgency={urgency}" if urgency else ""))
            v["description"] = desc[:3000] or None
            v["summary"] = f"Debian scope: {scope}" if scope else None
            rec["metadata"]["raw_text"] = "\n".join(lines)[:6000] or None
            rec["metadata"]["raw_data"] = {
                "source": "Debian Security Tracker",
                "cve": cid,
                "packages": {pkg: {
                    "description": (e.get("description") or "")[:800],
                    "scope": e.get("scope"),
                    "releases": e.get("releases"),
                } for pkg, e in pkg_entries.items()},
            }
            finish_record(product_key, rec, ["debian", "distro-status"])
            bump(counts, product_key, "debian_tracker",
                 "https://security-tracker.debian.org/tracker/data/json")
            checked_cves.add(cid)
    print(f"[debian] saved {sum(v.get('debian_tracker', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products ({len(checked_cves)} CVEs)")
    return counts


# ------------------------------------------------------------------ Red Hat --
def _parse_rpm_nv(pkg_str: str | None) -> tuple[str | None, str | None]:
    """'openssh-0:8.7p1-38.el9_4.1' -> ('openssh', '8.7p1-38.el9_4.1')."""
    s = str(pkg_str or "").strip()
    if not s:
        return None, None
    m = re.match(r"^(.+?)-(\d+:)?([0-9][^-]*(?:-[^-]+)+)$", s)
    if not m:
        # fallback: split at first epoch-like segment
        m2 = re.match(r"^(.+?)-(?:(\d+):)?(.+)$", s)
        if not m2:
            return s, None
        return m2.group(1), m2.group(3)
    return m.group(1), m.group(3)


def collect_redhat(only: set[str] | None = None) -> dict:
    cve_to_product, _ = known_cve_maps()
    raw = RAW / "redhat"
    raw.mkdir(parents=True, exist_ok=True)
    products = [p.key for p in PRODUCTS
                if p.key in DISTRO_PRODUCTS and (not only or p.key in only)]
    targets: dict[str, list[str]] = {}
    for product_key in products:
        pkg = RPM_PKG.get(product_key)
        if pkg:
            targets[product_key] = [pkg]

    # 1) package -> CVE list (live API, cached)
    list_paths: dict[tuple[str, str], list[str]] = {}
    for product_key, pkgs in targets.items():
        for pkg in pkgs:
            cves: list[str] = []
            for page in range(1, 8):
                cache = raw / f"list_{pkg}_{page}.json"
                data = fetch_json(
                    "https://access.redhat.com/hydra/rest/securitydata/cve.json"
                    f"?package={pkg}&per_page=1000&page={page}",
                    cache, timeout=60)
                if not isinstance(data, list) or not data:
                    break
                cves.extend(str(x.get("CVE") or "") for x in data
                            if isinstance(x, dict))
                if len(data) < 1000:
                    break
                time.sleep(0.4)
            list_paths[(product_key, pkg)] = [
                c for c in dict.fromkeys(cves)
                if CVE_RE.fullmatch(c) and c in cve_to_product
                and (cve_to_product.get(c) == product_key
                     or cve_to_product.get(c) in DISTRO_PRODUCTS)
            ]

    # 2) details per CVE (parallel fetch with cache)
    needed: dict[str, list[str]] = defaultdict(list)
    for (product_key, _pkg), cves in list_paths.items():
        for cid in cves:
            if product_key not in needed[cid]:
                needed[cid].append(product_key)
    print(f"[redhat] {len(needed)} unique CVEs to detail-fetch")
    details: dict[str, Any] = {}

    def detail_work(cid: str):
        return cid, fetch_json(
            f"https://access.redhat.com/hydra/rest/securitydata/cve/{cid}.json",
            raw / f"{cid}.json", timeout=60)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for cid, data in pool.map(detail_work, sorted(needed)):
            details[cid] = data

    # 3) build records
    counts: dict = {}
    source_url = "https://access.redhat.com/security/security-updates/"
    for cid, product_keys in sorted(needed.items()):
        data = details.get(cid)
        if not isinstance(data, dict):
            continue
        details_list = data.get("details") or []
        if isinstance(details_list, str):
            details_list = [details_list]
        description = max((str(x) for x in details_list), key=len, default="")
        cvss3 = data.get("cvss3") or {}
        score = None
        try:
            if cvss3.get("cvss3_base_score") not in (None, ""):
                score = float(cvss3["cvss3_base_score"])
        except Exception:
            score = None
        severity = sev_from_redhat(data.get("threat_severity")) or \
            R.severity_from_score(score)
        cwe_raw = data.get("cwe")
        if isinstance(cwe_raw, list):
            cwe_text = " ".join(str(x) for x in cwe_raw)
        else:
            cwe_text = str(cwe_raw or "")
        cwes: list[str] = []
        for c in CWE_RE.findall(cwe_text):
            num = int(re.sub(r"\D", "", c) or "0")
            if num > 0:
                norm = f"CWE-{num}"
                if norm not in cwes:
                    cwes.append(norm)
        cwes.sort(key=lambda x: int(x.split("-")[1]))
        refs_raw = data.get("references") or []
        refs: list[str] = []
        for item in refs_raw:
            for u in re.split(r"\s+", str(item or "")):
                if u.startswith("http") and u not in refs:
                    refs.append(u)
        for product_key in product_keys:
            pkg_entries_fixed = []
            pkg_entries_state = []
            for e in data.get("affected_release") or []:
                if not isinstance(e, dict):
                    continue
                pkg_name, ver = _parse_rpm_nv(e.get("package"))
                if not pkg_name or not pkg_matches_product(pkg_name, product_key,
                                                           RPM_PKG):
                    continue
                pkg_entries_fixed.append((pkg_name, ver, e))
            for e in data.get("package_state") or []:
                if not isinstance(e, dict):
                    continue
                pkg_name = str(e.get("package_name") or "")
                if not pkg_matches_product(pkg_name, product_key, RPM_PKG):
                    continue
                pkg_entries_state.append((pkg_name, e))
            if not pkg_entries_fixed and not pkg_entries_state:
                continue

            rec = R.new_record(
                cid, "redhat_security",
                url=f"https://access.redhat.com/security/cve/{cid}",
                document_title=f"{cid} Red Hat Security Advisory",
                document_id=cid,
                published_at=str(data.get("public_date") or "") or None)
            v = rec["vulnerability"]
            v["vendor"] = "Red Hat"
            v["product"] = product_name(product_key)
            v["description"] = description[:3000] or None
            v["title"] = ((data.get("bugzilla") or {}).get("description")
                          if isinstance(data.get("bugzilla"), dict) else None)
            v["cwe"] = cwes
            rec["severity"]["severity"] = severity
            if score is not None:
                rec["severity"]["cvss"].append({
                    "version": "3.1", "score": score,
                    "severity": severity,
                    "vector": cvss3.get("cvss3_scoring_vector"),
                    "source": "Red Hat", "type": "vendor",
                })
            fixed_seen: set = set()
            unaffected_seen: set = set()
            for pkg_name, ver, e in pkg_entries_fixed:
                platform = str(e.get("product_name") or "Red Hat")
                advisory = str(e.get("advisory") or "")
                note = ("Red Hat fixed package version"
                        + (f" (advisory {advisory})" if advisory else ""))
                add_fixed(rec, pkg_name, ver, platform, note, fixed_seen)
                add_patch(rec, cid,
                          f"https://access.redhat.com/errata/{advisory}"
                          if advisory else f"https://access.redhat.com/security/cve/{cid}",
                          advisory or f"Red Hat update for {cid}", ver)
                if advisory and advisory not in rec["related_advisories"]:
                    rec["related_advisories"].append(advisory)
            kept_state: list[dict] = []
            for pkg_name, e in pkg_entries_state:
                state = str(e.get("fix_state") or "")
                platform = str(e.get("product_name") or "Red Hat")
                if state.lower() == "not affected":
                    if len(rec["versions"]["unaffected"]) >= 40:
                        continue
                    add_unaffected(rec, pkg_name, platform,
                                   f"Red Hat: {state}", unaffected_seen)
                else:
                    pkg_list = rec["versions"]["affected_platforms"]
                    label = f"{platform} ({state})"
                    if label not in pkg_list and len(pkg_list) < 40:
                        pkg_list.append(label)
                if len(kept_state) < 60:
                    kept_state.append({
                        "product_name": platform, "fix_state": state,
                        "package_name": pkg_name, "cpe": e.get("cpe"),
                    })
            for pkg_name, _ver, _e in pkg_entries_fixed:
                if pkg_name not in rec["versions"]["package_names"]:
                    rec["versions"]["package_names"].append(pkg_name)
            for pkg_name, _e in pkg_entries_state:
                if pkg_name not in rec["versions"]["package_names"]:
                    rec["versions"]["package_names"].append(pkg_name)
            if data.get("mitigation"):
                rec["remediation"]["mitigations"].append(
                    str(data["mitigation"])[:1000])
            if data.get("statement"):
                rec["attack"]["prerequisites"] = str(data["statement"])[:1000]
            rec["references"] = [{"url": u, "tags": []} for u in refs[:20]]
            rec["metadata"]["raw_text"] = (
                f"Red Hat severity: {data.get('threat_severity')} | "
                f"CVSS3: {cvss3.get('cvss3_base_score')} | "
                f"advisories: {', '.join(rec['related_advisories'])}"
            )
            rec["metadata"]["raw_data"] = {
                "source": "Red Hat Hydra REST API",
                "cve": cid,
                "threat_severity": data.get("threat_severity"),
                "cvss3": cvss3,
                "cwe": data.get("cwe"),
                "affected_release": [
                    {"product_name": e.get("product_name"),
                     "advisory": e.get("advisory"),
                     "package": p,
                     "release_date": e.get("release_date"),
                     "cpe": e.get("cpe")}
                    for p, _v, e in pkg_entries_fixed[:80]
                ],
                "package_state": kept_state,
                "details": details_list[:3],
                "statement": str(data.get("statement") or "")[:1500] or None,
                "mitigation": str(data.get("mitigation") or "")[:1500] or None,
                "references": refs_raw[:20],
                "bugzilla": data.get("bugzilla"),
                "public_date": data.get("public_date"),
            }
            finish_record(product_key, rec, ["redhat", "distro-status"])
            bump(counts, product_key, "redhat_security", source_url)
    print(f"[redhat] saved {sum(v.get('redhat_security', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products")
    return counts


# -------------------------------------------------------------------- SUSE ---
def _suse_parse_page(cid: str, html: str) -> dict:
    soup = BeautifulSoup(html, "lxml")
    if not soup.title or "404" in soup.title.get_text():
        return {"ok": False}
    for tag in soup(["script", "style", "noscript", "svg", "header", "footer"]):
        tag.decompose()
    text = soup.get_text("\n")
    lines = [re.sub(r"\s+", " ", l).strip() for l in text.splitlines()]
    lines = [l for l in lines if l]
    desc = ""
    for i, l in enumerate(lines):
        if l == "Description" and i + 1 < len(lines):
            parts = []
            for nxt in lines[i + 1:i + 8]:
                if nxt.lower().startswith(("suse information", "cvss", "overall state",
                                           "upstream information")):
                    break
                parts.append(nxt)
            desc = " ".join(parts).strip()
            break
    sev = None
    for i, l in enumerate(lines):
        if l.lower().startswith("this issue is currently rated as having"):
            if i + 1 < len(lines):
                sev = sev_from_word(lines[i + 1])
            break
    score = None
    vector = None
    for table in soup.find_all("table"):
        rows = table.find_all("tr")
        for tr in rows:
            cells = [td.get_text(" ", strip=True) for td in tr.find_all(["td", "th"])]
            if cells and cells[0].lower() == "base score":
                for cell in reversed(cells[1:]):
                    try:
                        score = float(cell)
                        break
                    except Exception:
                        continue
                if score is not None:
                    break
            if cells and cells[0].lower() == "vector":
                for cell in reversed(cells[1:]):
                    if cell.upper().startswith("CVSS:"):
                        vector = cell
                        break
        if score is not None:
            break
    fixed: list[tuple[str, str, str | None]] = []
    unaffected: list[tuple[str, str, str]] = []
    statuses: list[str] = []
    for table in soup.find_all("table"):
        headers = [th.get_text(" ", strip=True).lower()
                   for th in table.find_all("th")]
        if any("fixed package version" in h for h in headers):
            for tr in table.find_all("tr"):
                cells = [td.get_text(" ", strip=True) for td in tr.find_all("td")]
                if len(cells) < 2:
                    continue
                prod_cell, ver_cell = cells[0], cells[1]
                platform = "SUSE Linux Enterprise"
                mprod = re.match(r"^(.*?)(?: Container | Image | SUSE |$)", prod_cell)
                if mprod and mprod.group(1).strip():
                    platform = mprod.group(1).strip()[:80]
                for m in re.finditer(
                        r"([A-Za-z0-9][A-Za-z0-9+._-]*)\s*>=\s*([^\s;,]+)",
                        ver_cell):
                    fixed.append((m.group(1), m.group(2), platform))
        elif ("source package" in headers and "state" in headers):
            for tr in table.find_all("tr"):
                cells = [td.get_text(" ", strip=True) for td in tr.find_all("td")]
                if len(cells) < 3:
                    continue
                prod_cell, pkg_cell, state_cell = cells[0], cells[1], cells[2]
                statuses.append(f"  {prod_cell[:120]} | {pkg_cell} | {state_cell}")
                if state_cell.lower() == "not affected":
                    unaffected.append((pkg_cell, prod_cell[:120], state_cell))
    return {"ok": True, "description": desc[:3000], "severity": sev,
            "score": score, "vector": vector, "fixed": fixed,
            "unaffected": unaffected, "statuses": statuses}


def collect_suse(only: set[str] | None = None) -> dict:
    _, product_cves = known_cve_maps()
    raw = RAW / "suse"
    raw.mkdir(parents=True, exist_ok=True)
    products = [p.key for p in PRODUCTS
                if p.key in DISTRO_PRODUCTS and (not only or p.key in only)]
    # CVE -> product(s) already in dataset for the relevant products
    target: dict[str, set[str]] = defaultdict(set)
    for product_key in products:
        for cid in product_cves.get(product_key, set()):
            target[cid].add(product_key)
    urls = [f"https://www.suse.com/security/cve/{cid}.html"
            for cid in sorted(target)]
    print(f"[suse] fetching {len(urls)} CVE pages (cached: "
          f"{sum(1 for cid in target if (raw / (cid + '.html')).exists())})")
    pages = fetch_many(urls, raw, timeout=45, workers=5, retry_202=True)
    counts: dict = {}
    source_url = "https://www.suse.com/security/cve/"
    for cid, product_keys in sorted(target.items()):
        url = f"https://www.suse.com/security/cve/{cid}.html"
        html = pages.get(url)
        if not html:
            continue
        parsed = _suse_parse_page(cid, html)
        if not parsed.get("ok"):
            continue
        for product_key in sorted(product_keys):
            base = SUSE_PKG.get(product_key, "")
            fixed = [(p, v, plat) for p, v, plat in parsed["fixed"]
                     if pkg_matches_product(p, product_key, SUSE_PKG)]
            unaffected = [(p, plat, st) for p, plat, st in parsed["unaffected"]
                          if pkg_matches_product(p, product_key, SUSE_PKG)]
            if not fixed and not unaffected:
                continue
            rec = R.new_record(
                cid, "suse_security", url=url,
                document_title=f"{cid} SUSE Security Advisory",
                document_id=cid)
            v = rec["vulnerability"]
            v["vendor"] = "SUSE"
            v["product"] = product_name(product_key)
            v["description"] = parsed.get("description") or None
            rec["severity"]["severity"] = parsed.get("severity")
            if parsed.get("score") is not None:
                rec["severity"]["cvss"].append({
                    "version": "3.1" if (parsed.get("vector") or "").startswith("CVSS:3")
                    else "2.0",
                    "score": parsed["score"],
                    "severity": parsed.get("severity"),
                    "vector": parsed.get("vector"),
                    "source": "SUSE", "type": "vendor",
                })
            fixed_seen: set = set()
            for pkg_name, ver, platform in fixed:
                add_fixed(rec, pkg_name, ver, platform,
                          "SUSE fixed package version", fixed_seen)
                if pkg_name not in rec["versions"]["package_names"]:
                    rec["versions"]["package_names"].append(pkg_name)
            unaffected_seen: set = set()
            for pkg_name, platform, state in unaffected[:40]:
                add_unaffected(rec, pkg_name, platform,
                               f"SUSE: {state}", unaffected_seen)
            rec["metadata"]["raw_text"] = "\n".join(parsed["statuses"])[:6000] or None
            rec["metadata"]["raw_data"] = {
                "source": "SUSE CVE page",
                "cve": cid,
                "url": url,
                "severity": parsed.get("severity"),
                "base_score": parsed.get("score"),
                "vector": parsed.get("vector"),
                "fixed_entries": [{"package": p, "version": v, "platform": pl}
                                  for p, v, pl in parsed["fixed"][:100]],
                "status_rows": parsed["statuses"][:200],
            }
            finish_record(product_key, rec, ["suse", "distro-status"])
            bump(counts, product_key, "suse_security", source_url)
    print(f"[suse] saved {sum(v.get('suse_security', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products")
    return counts


# ------------------------------------------------------------------ Alpine --
ALPINE_PKG = {"openssh": "openssh", "httpd": "apache2", "nginx": "nginx",
              "grafana": "grafana"}


def collect_alpine(only: set[str] | None = None) -> dict:
    root = fetch("https://secdb.alpinelinux.org/", RAW / "alpine" / "index.html",
                 timeout=30, use_curl=True)
    if not root:
        print("[alpine] index fetch failed")
        return {}
    releases = sorted(set(re.findall(r'href="(v3\.\d+)/"', root)),
                      key=lambda v: tuple(int(x) for x in v[1:].split(".")))
    # include edge as well (latest package status)
    repos = ["main", "community"]
    by_key: dict[tuple[str, str], dict] = {}
    counts: dict = {}
    for rel in releases + ["edge"]:
        for repo in repos:
            url = f"https://secdb.alpinelinux.org/{rel}/{repo}.json"
            cache = RAW / "alpine" / f"{rel}_{repo}.json"
            data = fetch_json(url, cache, timeout=40, use_curl=True)
            if not isinstance(data, dict):
                continue
            for entry in data.get("packages") or []:
                pkg = entry.get("pkg") if isinstance(entry, dict) else None
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("name") or "")
                product_key = None
                for pk, base in ALPINE_PKG.items():
                    if name == base or name.startswith(base + "-"):
                        product_key = pk
                        break
                if not product_key or (only and product_key not in only):
                    continue
                secfixes = pkg.get("secfixes") or {}
                if not isinstance(secfixes, dict):
                    continue
                for version, cve_list in secfixes.items():
                    if not isinstance(cve_list, list):
                        continue
                    for token in cve_list:
                        for cid in CVE_RE.findall(str(token)):
                            key = (cid, product_key)
                            item = by_key.setdefault(key, {
                                "name": name, "fixed": [], "notes": [],
                            })
                            if str(version) == "0":
                                note = f"Alpine {rel}/{repo} lists no fixed version"
                                if note not in item["notes"]:
                                    item["notes"].append(note)
                            else:
                                item["fixed"].append((
                                    name, str(version), f"Alpine Linux {rel}",
                                    f"Alpine secdb fixed package version ({repo})",
                                ))
                            item.setdefault("releases", set()).add(rel)
    source_url = "https://secdb.alpinelinux.org/"
    for (cid, product_key), item in sorted(by_key.items()):
        rec = R.new_record(
            cid, "alpine_secdb", url=source_url,
            document_title=f"{cid} Alpine Linux secdb",
            document_id=f"{cid}:{product_key}")
        v = rec["vulnerability"]
        v["vendor"] = "Alpine Linux"
        v["product"] = product_name(product_key)
        rec["versions"]["package_names"] = [item["name"]]
        fixed_seen: set = set()
        for pkg_name, ver, platform, note in item["fixed"]:
            add_fixed(rec, pkg_name, ver, platform, note, fixed_seen)
        rels = sorted(item.get("releases") or [])
        if item["notes"]:
            rec["versions"]["notes"] = "; ".join(item["notes"])[:1500]
        rec["metadata"]["raw_text"] = (
            f"Alpine packages: {item['name']}; fixed versions: "
            + ", ".join(f"{p} {v} [{pl}]" for p, v, pl, _ in item["fixed"])[:4000]
            + f"; releases: {', '.join(rels)}"
        )
        rec["metadata"]["raw_data"] = {
            "source": "Alpine secdb",
            "cve": cid,
            "package": item["name"],
            "releases": rels,
            "fixed": [{"package": p, "version": v, "platform": pl}
                      for p, v, pl, _ in item["fixed"]],
            "no_fixed_notes": item["notes"],
        }
        finish_record(product_key, rec, ["alpine", "distro-status"])
        bump(counts, product_key, "alpine_secdb", source_url)
    print(f"[alpine] saved {sum(v.get('alpine_secdb', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products")
    return counts


# -------------------------------------------------------------------- Alma --
def collect_alma(only: set[str] | None = None) -> dict:
    errata: list[dict] = []
    for major in (8, 9):
        url = f"https://errata.almalinux.org/{major}/errata.json"
        data = fetch_json(url, RAW / "alma" / f"errata_{major}.json",
                          timeout=180, use_curl=True)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    item = dict(item)
                    item.setdefault("_major", major)
                    errata.append(item)
    by_key: dict[tuple[str, str], dict] = {}
    for item in errata:
        # CVE references
        refs = item.get("references") or []
        cves = []
        self_url = None
        for r in refs:
            if not isinstance(r, dict):
                continue
            if str(r.get("type") or "").lower() == "cve":
                cid = str(r.get("id") or "")
                if CVE_RE.fullmatch(cid):
                    cves.append(cid)
            elif str(r.get("type") or "").lower() == "self":
                self_url = r.get("href")
        if not cves:
            continue
        # packages per product
        pls = item.get("pkglist")
        if isinstance(pls, dict):
            pls = [pls]
        packages_by_product: dict[str, list[dict]] = defaultdict(list)
        for pl in pls or []:
            if not isinstance(pl, dict):
                continue
            pl_name = str(pl.get("name") or "")
            m = re.search(r"almalinux-(\d+)", pl_name)
            major = int(m.group(1)) if m else item.get("_major", 9)
            for pkg in pl.get("packages") or []:
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("name") or "")
                product_key = None
                for pk in DISTRO_PRODUCTS:
                    if pkg_matches_product(name, pk, RPM_PKG):
                        product_key = pk
                        break
                if not product_key or (only and product_key not in only):
                    continue
                ver = str(pkg.get("version") or "")
                rel = str(pkg.get("release") or "")
                epoch = str(pkg.get("epoch") or "0")
                full = f"{ver}-{rel}" if rel else ver
                if epoch and epoch not in {"0", "None"} and not full.startswith(f"{epoch}:"):
                    full = f"{epoch}:{full}"
                packages_by_product[product_key].append({
                    "package": name, "version": full,
                    "platform": f"AlmaLinux {major}",
                    "arch": pkg.get("arch"),
                })
        if not packages_by_product:
            continue
        item_id = str(item.get("updateinfo_id") or "")
        severity = sev_from_word(item.get("severity"))
        title = str(item.get("title") or item.get("summary") or item_id)
        desc = str(item.get("description") or item.get("summary") or "")
        url = self_url or f"https://errata.almalinux.org/{item.get('_major', 9)}/{item_id.replace(':', '-')}.html"
        for product_key, pkgs in packages_by_product.items():
            for cid in cves:
                key = (cid, product_key)
                slot = by_key.setdefault(key, {
                    "item": item, "item_id": item_id, "url": url,
                    "severity": severity, "title": title, "description": desc,
                    "packages": [],
                })
                for p in pkgs:
                    slot["packages"].append(p)
    counts: dict = {}
    source_url = "https://errata.almalinux.org/"
    for (cid, product_key), slot in sorted(by_key.items()):
        item = slot["item"]
        idate = item.get("issued_date")
        if isinstance(idate, dict):
            idate = idate.get("$date")
        published = None
        if isinstance(idate, (int, float)):
            published = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                      time.gmtime(idate / 1000.0))
        rec = R.new_record(
            cid, "almalinux_errata", url=slot["url"],
            document_title=f"{slot['item_id']} {slot['title']}"[:300],
            document_id=slot["item_id"],
            published_at=published, updated_at=published)
        v = rec["vulnerability"]
        v["vendor"] = "AlmaLinux"
        v["product"] = product_name(product_key)
        v["title"] = slot["title"][:200] or None
        v["description"] = slot["description"][:3000] or None
        rec["severity"]["severity"] = slot["severity"]
        fixed_seen: set = set()
        for p in slot["packages"]:
            add_fixed(rec, p["package"], p["version"], p["platform"],
                      f"AlmaLinux errata {slot['item_id']}", fixed_seen)
            if p["package"] not in rec["versions"]["package_names"]:
                rec["versions"]["package_names"].append(p["package"])
            add_patch(rec, cid, slot["url"],
                      f"AlmaLinux {p['platform']} {slot['item_id']}",
                      p["version"], published)
        refs = []
        for r in item.get("references") or []:
            if isinstance(r, dict) and r.get("href"):
                refs.append({"url": r["href"], "tags": [r.get("type") or ""]})
        rec["references"] = refs[:20]
        rec["metadata"]["raw_text"] = (
            f"{slot['item_id']} | {slot['title']} | severity: {item.get('severity')}"
            + "\n" + "\n".join(f"  {p['package']} {p['version']} [{p['platform']}]"
                               for p in slot["packages"][:80])
        )[:6000]
        rec["metadata"]["raw_data"] = {
            "source": "AlmaLinux errata JSON",
            "cve": cid,
            "updateinfo_id": slot["item_id"],
            "title": slot["title"],
            "description": slot["description"],
            "severity": item.get("severity"),
            "type": item.get("type"),
            "issued_date": published,
            "packages": slot["packages"][:150],
            "references": item.get("references"),
        }
        finish_record(product_key, rec, ["almalinux", "distro-status"])
        bump(counts, product_key, "almalinux_errata", source_url)
    print(f"[alma] saved {sum(v.get('almalinux_errata', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products")
    return counts


# ------------------------------------------------------------------ Amazon --
def _alas_rss_entries(rss_text: str, feed_name: str) -> list[dict]:
    try:
        root = ET.fromstring(rss_text)
    except Exception:
        return []
    out = []
    for it in root.findall(".//item"):
        title = it.findtext("title") or ""
        desc = it.findtext("description") or ""
        link = it.findtext("link") or ""
        cves = sorted(set(CVE_RE.findall(desc + " " + title)))
        pkg = title.split("):", 1)[-1].strip() if "):" in title else ""
        out.append({
            "feed": feed_name, "title": title.strip(), "link": link.strip(),
            "cves": cves, "pkg": pkg,
            "pubDate": (it.findtext("pubDate") or "").strip(),
        })
    return out


def _parse_alas_page(html: str) -> dict:
    m = re.search(r"<h1[^>]*>\s*(ALAS[^<\s]+)\s*</h1>", html, re.I)
    doc_id = m.group(1) if m else ""
    m_sev = re.search(r"Severity:\s*</b>\s*(?:<[^>]+>\s*)*(.*?)</", html, re.I | re.S)
    severity = None
    m_alert = re.search(r"<title>(.*?)</title>", html, re.I | re.S)
    title = m_alert.group(1).strip() if m_alert else ""
    m_title = re.search(r"ALAS[^ ]*\s*\((\w+)\):\s*([^\s<]+)", title)
    severity_word = m_title.group(1) if m_title else ""
    severity = sev_from_word(severity_word)
    affected_pkgs: list[str] = []
    m_aff = re.search(r"Affected Packages:(.*?)(?:Issue Correction|Additional References|</div>)",
                      html, re.S | re.I)
    if m_aff:
        chunk = re.sub(r"<[^>]+>", " ", m_aff.group(1))
        affected_pkgs = [t for t in re.split(r"[\s,]+", chunk.strip()) if t]
    # New Packages section: <pre> with arch headers and pkg-ver.arch lines
    new_pkgs: list[dict] = []
    m_new = re.search(r"id='new_packages'.*?<pre>(.*?)</pre>",
                      html, re.S | re.I)
    if m_new:
        chunk = m_new.group(1)
        chunk = (chunk.replace("<br />", "\n").replace("<br>", "\n")
                 .replace("&nbsp;", " ").replace("&amp;", "&"))
        chunk = re.sub(r"<[^>]+>", "", chunk)
        arch = None
        for raw_line in chunk.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.endswith(":"):
                arch = line[:-1].strip()
                continue
            token = line
            mm = re.match(
                r"^(.+?)-(\d[^-]*(?:-[^-]+)*)\.(x86_64|aarch64|noarch|i686|src|ppc64le|s390x)$",
                token)
            if mm:
                new_pkgs.append({"package": mm.group(1),
                                 "version": mm.group(2),
                                 "arch": arch or mm.group(3)})
    return {"doc_id": doc_id, "severity": severity,
            "affected_pkgs": affected_pkgs, "new_pkgs": new_pkgs,
            "title": title}


def collect_amazon(only: set[str] | None = None) -> dict:
    feeds = [
        ("AL2023", "https://alas.aws.amazon.com/AL2023/alas.rss", "Amazon Linux 2023"),
        ("AL2", "https://alas.aws.amazon.com/AL2/alas.rss", "Amazon Linux 2"),
        ("AL2027", "https://alas.aws.amazon.com/AL2027/alas.rss", "Amazon Linux 2027"),
    ]
    raw = RAW / "alas"
    raw.mkdir(parents=True, exist_ok=True)
    candidates: dict[str, dict] = {}
    for feed, url, platform in feeds:
        text = fetch(url, raw / f"{feed}.rss", timeout=90, use_curl=True)
        if not text:
            print(f"[amazon] feed {feed} unavailable")
            continue
        entries = _alas_rss_entries(text, feed)
        for e in entries:
            # prefilter by target package name in title
            product_keys = set()
            for pk in DISTRO_PRODUCTS:
                if pk == "tomcat":
                    if (e["pkg"] in {"tomcat", "tomcat9", "tomcat10"}
                            or re.match(r"^tomcat(9|10)?$", e["pkg"])):
                        product_keys.add(pk)
                elif pkg_matches_product(e["pkg"], pk, RPM_PKG):
                    product_keys.add(pk)
            if not product_keys:
                continue
            if not e["link"]:
                continue
            slot = candidates.setdefault(e["link"], {
                "entry": e, "feeds": set(), "platforms": set(),
                "product_keys": set(),
            })
            slot["feeds"].add(feed)
            slot["platforms"].add(platform)
            slot["product_keys"] |= product_keys
    print(f"[amazon] {len(candidates)} candidate advisory pages")
    urls = sorted(candidates)
    pages = fetch_many(urls, raw, timeout=45, workers=6, use_curl=True)
    parsed: dict[str, dict] = {}
    for url in urls:
        html = pages.get(url)
        if html:
            parsed[url] = _parse_alas_page(html)
    # build records
    by_key: dict[tuple[str, str], dict] = {}
    for url, slot in candidates.items():
        p = parsed.get(url)
        if not p:
            continue
        entry = slot["entry"]
        cves = set(entry["cves"])
        if not cves:
            # fall back to any CVEs in the advisory page
            cves = set(CVE_RE.findall(p.get("title", "")))
        # map packages from affected + new packages to product keys
        pkg_products: dict[str, set[str]] = defaultdict(set)
        for pkg in p.get("affected_pkgs", []) + [x["package"] for x in p.get("new_pkgs", [])]:
            for pk in slot["product_keys"]:
                if pkg_matches_product(pkg, pk, RPM_PKG):
                    pkg_products[pk].add(pkg)
        if not pkg_products:
            continue
        doc_id = p.get("doc_id") or entry["title"].split(" ")[0]
        for product_key, pkgs in pkg_products.items():
            if only and product_key not in only:
                continue
            for cid in sorted(cves):
                slot2 = by_key.setdefault((cid, product_key), {
                    "url": url, "doc_id": doc_id,
                    "severity": p.get("severity") or sev_from_word(
                        re.search(r"\((\w+)\)", entry["title"]).group(1)
                        if re.search(r"\((\w+)\)", entry["title"]) else ""),
                    "title": entry["title"],
                    "platforms": slot["platforms"],
                    "feeds": slot["feeds"],
                    "packages": [],
                    "affected_pkgs": p.get("affected_pkgs", []),
                    "pubDate": entry.get("pubDate"),
                })
                for np in p.get("new_pkgs", []):
                    if not pkg_matches_product(np["package"], product_key, RPM_PKG):
                        continue
                    low = np["package"].lower()
                    if any(k in low for k in ("debuginfo", "debugsource",
                                              "debug", "-dbg")):
                        continue
                    slot2["packages"].append(np)
    counts: dict = {}
    source_url = "https://alas.aws.amazon.com/"
    for (cid, product_key), slot in sorted(by_key.items()):
        rec = R.new_record(
            cid, "amazon_linux", url=slot["url"],
            document_title=f"{slot['doc_id']} {slot['title']}"[:300],
            document_id=slot["doc_id"])
        v = rec["vulnerability"]
        v["vendor"] = "Amazon Web Services"
        v["product"] = product_name(product_key)
        v["title"] = slot["title"][:200] or None
        v["description"] = None
        rec["severity"]["severity"] = slot.get("severity")
        fixed_seen: set = set()
        # Merge platforms: one fixed row per package/version/platform
        seen_pkg_ver: set = set()
        platforms = sorted(slot["platforms"])
        for np in slot["packages"]:
            key = (np["package"], np["version"])
            if key in seen_pkg_ver:
                continue
            seen_pkg_ver.add(key)
            for platform in platforms:
                add_fixed(rec, np["package"], np["version"], platform,
                          f"Amazon Linux advisory {slot['doc_id']}", fixed_seen)
            if np["package"] not in rec["versions"]["package_names"]:
                rec["versions"]["package_names"].append(np["package"])
        rec["remediation"]["remediation_steps"] = (
            f"Update with: dnf update --advisory {slot['doc_id']}")
        rec["versions"]["affected_platforms"] = sorted(
            set(slot["affected_pkgs"]))[:40]
        rec["metadata"]["raw_text"] = (
            f"{slot['doc_id']} | {slot['title']} | severity: {slot.get('severity')}"
            + "\nAffected packages: " + ", ".join(slot["affected_pkgs"][:40])
            + "\nNew packages: " + ", ".join(
                f"{np['package']} {np['version']}" for np in slot["packages"][:80])
        )[:6000]
        rec["metadata"]["raw_data"] = {
            "source": "Amazon Linux Security Center (ALAS)",
            "cve": cid,
            "advisory": slot["doc_id"],
            "title": slot["title"],
            "url": slot["url"],
            "severity": slot.get("severity"),
            "platforms": platforms,
            "affected_pkgs": slot["affected_pkgs"][:60],
            "new_pkgs": slot["packages"][:150],
        }
        finish_record(product_key, rec, ["amazon-linux", "distro-status"])
        bump(counts, product_key, "amazon_linux", source_url)
    print(f"[amazon] saved {sum(v.get('amazon_linux', {}).get('records', 0) for v in counts.values())}"
          f" records across {len(counts)} products")
    return counts


# -------------------------------------------------------------------- main --
COLLECTORS = {
    "debian": collect_debian,
    "redhat": collect_redhat,
    "suse": collect_suse,
    "alpine": collect_alpine,
    "alma": collect_alma,
    "amazon": collect_amazon,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="debian,redhat,alpine,alma,amazon,suse",
                    help="comma list of sources to run")
    ap.add_argument("--only", default="", help="comma list of product keys")
    args = ap.parse_args()
    only = {k.strip() for k in args.only.split(",") if k.strip()} or None
    selected = [s.strip() for s in args.sources.split(",") if s.strip()]
    all_counts: dict[str, dict] = {}
    for name in selected:
        fn = COLLECTORS.get(name)
        if not fn:
            print(f"[distro] unknown source: {name}")
            continue
        t0 = time.time()
        counts = fn(only)
        print(f"[distro] {name} finished in {round(time.time() - t0, 1)}s")
        for prod, sources in counts.items():
            for src, info in sources.items():
                m = all_counts.setdefault(prod, {}).setdefault(src, {
                    "records": 0, "url": info.get("url")})
                m["records"] = int(m.get("records", 0)) + int(info.get("records", 0))
    for prod, sources in sorted(all_counts.items()):
        R.finalize(prod, sources)
    total = sum(int(info.get("records", 0))
                for sources in all_counts.values() for info in sources.values())
    print(f"[distro] finalized {len(all_counts)} products, {total} new/updated records")


if __name__ == "__main__":
    main()
