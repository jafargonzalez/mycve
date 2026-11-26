"""Deterministic matching on the Qdrant KB (no LLM).

For one asset (product + version [+ distro package]) it answers, from the real
points in `vulnerabilities_v1`:

  in_range / out_of_range / uncertain / no_range   per CVE, per source
  Ubuntu backport status (fixed package version per release)
  cross-source disagreements (NVD CPE gaps vs vendor/CVE.org ranges)
  KEV / CVSS / source provenance for every claim

Rules that make this honest (all learned from the actual data):
- NVD points carry ranges for EVERY product in the CVE record (a single
  OpenSSH CVE lists netapp/freebsd/macos too) -> a range is only trusted for
  this product when its `cpe_product` or `package` belongs to the product.
- ranges whose bounds failed parsing are `match_all` with low confidence ->
  they never prove a match, they only keep the CVE as *uncertain*.
- CVE.org lists patched versions as single-version "affected" rows -> when all
  trusted ranges are singletons and none equals the target, that IS evidence of
  being outside the range (S09 distractor), but a match_all row from any source
  downgrades the verdict back to uncertain (S03 gap).
- Ubuntu `fixed:[{package,version,platform:jammy}]` = the backport boundary:
  banner version alone never proves a distro package vulnerable.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from qdrant_client import models

from . import config, versions
from .assets import Asset, codename_for
from .products import BY_KEY

# CPE product tokens per product_key (NVD cpe_product values seen in the data)
CPE_TOKENS: dict[str, set[str]] = {
    "openssh": {"openssh"},
    "httpd": {"http_server", "http_server_2.4", "apache_http_server"},
    "nginx": {"nginx"},
    "tomcat": {"tomcat", "tomcat_embed_root", "tomcat-embed-core"},
    "confluence": {"confluence", "confluence_server", "confluence_data_center",
                   "atlassian_confluence"},
    "jira": {"jira", "jira_core", "jira_service_management",
             "jira_service_management_data_center", "jira_software_data_center"},
    "jenkins": {"jenkins"},
    "gitlab": {"gitlab", "gitlab_ce", "gitlab_ee", "gitlab_community_edition",
               "gitlab_enterprise_edition"},
    "teamcity": {"teamcity"},
    "grafana": {"grafana", "grafana_enterprise", "grafana_oss"},
    "activemq": {"activemq", "activemq_legacy_openwire_module", "activemq-artemis"},
    "fortios": {"fortios", "fortios-6k7k", "fortios_6k7k"},
    "netscaler": {"netscaler_gateway", "netscaler_application_delivery_controller",
                  "netscaler_admxs", "netscaler_sdx"},
    "ivanti-ics": {"connect_secure", "pulse_connect_secure", "policy_secure",
                   "nearest_secure"},
    "panos": {"pan-os", "pan_os", "panos"},
    "bigip": {"big-ip_local_traffic_manager", "big-ip_access_policy_management",
              "big-ip_application_security_manager", "big-ip_edge_gateway",
              "big-ip_link_controller", "big-ip_policy_recognition_manager",
              "big-ip_webaccelerator", "big-ip_analytics"},
    "wordpress": {"wordpress"},
    "drupal": {"drupal"},
    "joomla": {"joomla"},
    "exchange": {"exchange_server"},
}

# tokens that make a `package` field (CVE.org style "Vendor:Product") ours
PKG_TOKENS: dict[str, list[str]] = {
    "openssh": ["openssh"], "httpd": ["http server", "http_server", "httpd"],
    "nginx": ["nginx"], "tomcat": ["tomcat"], "confluence": ["confluence"],
    "jira": ["jira"], "jenkins": ["jenkins"], "gitlab": ["gitlab"],
    "teamcity": ["teamcity"], "grafana": ["grafana"],
    "activemq": ["activemq", "activemq"], "fortios": ["fortios", "fortigate"],
    "netscaler": ["netscaler"], "ivanti-ics": ["connect secure", "pulse secure",
                                               "ics secure"],
    "panos": ["pan-os", "panos", "pan_os"], "bigip": ["big-ip", "bigip", "big ip"],
    "wordpress": ["wordpress"], "drupal": ["drupal"], "joomla": ["joomla"],
    "exchange": ["exchange server"],
}

# distro package names per product (Ubuntu source packages)
APT_PKGS: dict[str, list[str]] = {
    p.key: list(p.apt_source_packages) for p in BY_KEY.values()
}


# --------------------------------------------------------------------- records


@dataclass
class PointRec:
    """One Qdrant point reduced to what matching needs."""
    cve_id: str
    source_name: str
    source_type: str
    url: str
    title: str
    description: str
    record_id: str
    raw_ref: str
    published_at: str | None
    cvss: float | None
    severity: str | None
    kev: bool
    exploit: bool = False
    ranges: list[dict] = field(default_factory=list)
    unaffected: list[dict] = field(default_factory=list)
    fixed: list[dict] = field(default_factory=list)
    payload: dict = field(repr=False, default_factory=dict)

    @property
    def chunk_id(self) -> str:
        return f"{self.payload.get('product_key', '?')}:{self.record_id}"


@dataclass
class Candidate:
    cve: str
    verdict: str                      # in_range|uncertain|out_of_range|no_range|distro_fixed
    why: str
    cvss: float | None
    kev: bool
    severity: str | None
    title: str
    description: str
    vuln_types: list[str]
    cwe: list[str]
    sources: list[dict]               # {source,url,chunk_id,type}
    ranges_seen: list[str]            # human readable per-source range summary
    exploit: bool = False
    distro_fixed_version: str | None = None
    distro_status: str | None = None  # fixed|vulnerable|unknown|not_affected
    conflict_notes: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    singletons_only: bool = False
    points: list[PointRec] = field(default_factory=list, repr=False)

    def brief(self) -> dict:
        return {"cve": self.cve, "verdict": self.verdict, "cvss": self.cvss,
                "kev": self.kev, "distro": self.distro_status,
                "why": self.why[:300],
                "sources": [s["source"] for s in self.sources],
                "ranges": self.ranges_seen[:6]}


# ------------------------------------------------------------------- Qdrant IO


class ProductIndex:
    """All points of one product folder, grouped by CVE."""

    def __init__(self, client, product_key: str):
        self.product_key = product_key
        self.by_cve: dict[str, list[PointRec]] = {}
        offset = None
        flt = models.Filter(must=[models.FieldCondition(
            key="product_key", match=models.MatchValue(value=product_key))])
        while True:
            pts, offset = client.scroll(
                collection_name=config.QDRANT_COLLECTION, scroll_filter=flt,
                with_payload=True, with_vectors=False, limit=256, offset=offset)
            for p in pts:
                pl = p.payload or {}
                r = PointRec(
                    cve_id=pl.get("cve_id") or "",
                    source_name=pl.get("source_name") or pl.get("source_type") or "?",
                    source_type=pl.get("source_type") or "",
                    url=pl.get("source_url") or "",
                    title=(pl.get("document_title") or pl.get("title") or "")[:200],
                    description=pl.get("description") or "",
                    record_id=pl.get("record_id") or str(p.id),
                    raw_ref=pl.get("raw_ref") or "",
                    published_at=pl.get("published_at"),
                    cvss=pl.get("cvss_score"), severity=pl.get("severity"),
                    kev=bool(pl.get("cisa_kev")),
                    exploit=bool(pl.get("exploit_available")
                                  or pl.get("exploit_verified")),
                    ranges=pl.get("affected_ranges") or [],
                    unaffected=pl.get("unaffected_ranges") or [],
                    fixed=pl.get("fixed") or [],
                    payload=pl)
                self.by_cve.setdefault(r.cve_id, []).append(r)
            if offset is None:
                break

    def cves(self) -> list[str]:
        return list(self.by_cve)


_INDEX_CACHE: dict[str, ProductIndex] = {}


def index_for(client, product_key: str, refresh: bool = False) -> ProductIndex:
    if refresh or product_key not in _INDEX_CACHE:
        _INDEX_CACHE[product_key] = ProductIndex(client, product_key)
    return _INDEX_CACHE[product_key]


# ------------------------------------------------------------------ range logic


def _range_owned_by_us(pkey: str, r: dict) -> bool:
    """Does this range belong to OUR product (not another CPE in the record)?"""
    cpe = (r.get("cpe_product") or "").lower()
    if cpe:
        return cpe in CPE_TOKENS.get(pkey, set())
    pkg = (r.get("package") or "").lower()
    if pkg:
        return any(t in pkg for t in PKG_TOKENS.get(pkey, [pkey]))
    return True                      # advisory/ghsa rows without product qualifier


def _range_str(r: dict) -> str:
    s, e = r.get("version_start"), r.get("version_end")
    si, ei = r.get("version_start_inclusive"), r.get("version_end_inclusive")
    if r.get("match_all"):
        raw = (r.get("raw") or "").strip()
        return f"all/`{raw}`" if raw else "all"
    if s is not None and e is not None and s == e:
        return f"= {s}"
    parts = []
    if s is not None:
        parts.append((">=" if si else ">") + str(s))
    if e is not None:
        parts.append(("<=" if ei else "<") + str(e))
    return ",".join(parts) or "?"


def _contains(r: dict, v: str, dpkg: bool) -> bool:
    cmp_ = versions.dpkg_vercmp if dpkg else versions.vercmp
    s, e = r.get("version_start"), r.get("version_end")
    if s is not None:
        c = cmp_(v, str(s))
        if c < 0 or (c == 0 and not r.get("version_start_inclusive", True)):
            return False
    if e is not None:
        c = cmp_(v, str(e))
        if c > 0 or (c == 0 and not r.get("version_end_inclusive", True)):
            return False
    return s is not None or e is not None


def _usable(r: dict) -> bool:
    return bool(r.get("version_start") or r.get("version_end"))


JUNK_VERSIONS = {"0", "-", "", "n/a", "all", "*", "?"}


def _is_singleton(r: dict) -> bool:
    s, e = r.get("version_start"), r.get("version_end")
    return s is not None and s == e


def _is_junk_singleton(r: dict) -> bool:
    return _is_singleton(r) and str(r.get("version_start")).lower() in JUNK_VERSIONS


@dataclass
class VersionVerdict:
    verdict: str                      # in_range|uncertain|out_of_range|no_range
    why: str
    ranges_seen: list[str] = field(default_factory=list)


def _owned_ranges(pkey: str, recs: list[PointRec]) -> list[tuple[dict, PointRec]]:
    return [(r, rec) for rec in recs for r in rec.ranges
            if _range_owned_by_us(pkey, r)]


def version_verdict(pkey: str, version: str | None,
                    recs: list[PointRec]) -> VersionVerdict:
    owned = _owned_ranges(pkey, recs)
    seen = []
    for r, rec in owned[:12]:
        s = _range_str(r)
        tag = f"{s} [{rec.source_name}]"
        if tag not in seen:
            seen.append(tag)
    if not version:
        return VersionVerdict("unknown_version", "target version unknown", seen)
    real = [(r, rec) for r, rec in owned if _usable(r) and not _is_junk_singleton(r)]
    # TRUE match_all rows (source explicitly claims "all versions") are a real
    # vendor statement; confidence=low ones are failed prose parses (S02
    # 40438) and junk "0" singletons are CVE.org placeholders (S08 46604,
    # S09 23917) - neither may block a refutation.
    vague_true = [(r, rec) for r, rec in owned
                  if r.get("match_all") and str(r.get("confidence")) != "low"]
    vague_any = [(r, rec) for r, rec in owned
                 if r.get("match_all") or _is_junk_singleton(r)]
    if not real:
        if vague_any:
            return VersionVerdict(
                "uncertain", "no parsable range: "
                + ", ".join(sorted({rec.source_name for _, rec in vague_any})), seen)
        return VersionVerdict("no_range", "no version range for this product in KB", seen)
    for r, rec in real:
        if _contains(r, version, dpkg=False):
            return VersionVerdict(
                "in_range",
                f"{version} in {_range_str(r)} ({rec.source_name})", seen)
    srcs = ", ".join(sorted({rec.source_name for _, rec in real}))
    if all(_is_singleton(r) for r, _ in real):
        if vague_any:
            return VersionVerdict(
                "uncertain", f"explicit version list ({srcs}) does not include "
                             f"{version}, but "
                             f"{', '.join(sorted({rec.source_name for _, rec in vague_any}))} "
                             "is vague/unspecified -> possible coverage gap", seen)
        return VersionVerdict("out_of_range",
                              f"{version} not in the explicit version list ({srcs})", seen)
    if vague_true:
        # a source explicitly claims affected with unspecified versions for this
        # product while the precise sources leave the target in a gap: that is a
        # cross-source disagreement, not a refutation (challenge example 3).
        return VersionVerdict(
            "uncertain",
            f"precise ranges ({srcs}) do not cover {version}, but "
            f"{', '.join(sorted({rec.source_name for _, rec in vague_true}))} lists "
            "affected versions as unspecified -> vendor/collector ranges conflict", seen)
    return VersionVerdict("out_of_range",
                          f"{version} outside all trusted ranges ({srcs})", seen)


# ---------------------------------------------------------------- distro layer


@dataclass
class DistroVerdict:
    status: str | None                # fixed|vulnerable|not_affected|unknown|None
    fixed_version: str | None = None
    note: str = ""
    source_rec: PointRec | None = None


def _pkg_matches(pkg: str | None, product_key: str) -> bool:
    pkgs = APT_PKGS.get(product_key) or [product_key]
    p = (pkg or "").lower()
    return any(p == q.lower() or p.startswith(q.lower() + "-") or q.lower() in p
               for q in pkgs)


def distro_verdict(asset: Asset, recs: list[PointRec]) -> DistroVerdict:
    """Ubuntu backport evaluation. Only applies to Ubuntu assets.

    The tracker `fixed` rows (normalized N3) carry the package version that
    contains the backported fix for a given release (platform=codename).
    """
    if not asset.is_distro:
        return DistroVerdict(None)
    code = asset.os_codename or codename_for(asset.os_name)
    if not code:
        return DistroVerdict(None, note=f"unknown Ubuntu release '{asset.os_name}'")
    ub = [rec for rec in recs
          if "ubuntu" in (rec.source_name or "").lower()
          or "ubuntu" in (rec.source_type or "").lower()]
    if not ub:
        return DistroVerdict(None)
    fixed_v: str | None = None
    not_affected = False
    src: PointRec | None = None
    for rec in ub:
        for f in rec.fixed:
            if str(f.get("platform", "")).lower() == code and f.get("version") \
                    and _pkg_matches(f.get("package"), asset.product_key):
                fixed_v = str(f["version"])
                src = rec
        for u in rec.unaffected:
            if str(u.get("platform", "")).lower() == code \
                    and _pkg_matches(u.get("package"), asset.product_key):
                not_affected = True
                src = rec
    if fixed_v and asset.package_version:
        try:
            if versions.dpkg_ge(asset.package_version, fixed_v):
                return DistroVerdict(
                    "fixed", fixed_v,
                    f"installed package {asset.package_version} >= Ubuntu {code} "
                    f"fix {fixed_v} (backported, upstream number unchanged)", src)
            return DistroVerdict(
                "vulnerable", fixed_v,
                f"installed package {asset.package_version} < Ubuntu {code} "
                f"fix {fixed_v}", src)
        except Exception:
            return DistroVerdict("unknown", fixed_v,
                                 f"cannot compare {asset.package_version} with {fixed_v}", src)
    if fixed_v:
        return DistroVerdict("unknown", fixed_v,
                             f"Ubuntu {code} fixed in package {fixed_v}; installed "
                             "package version unknown -> check with the package manager",
                             src)
    if not_affected:
        return DistroVerdict("not_affected", None,
                             f"Ubuntu tracker: not-affected on {code}", src)
    return DistroVerdict("unknown", None,
                         f"Ubuntu tracker has this CVE but no {code} line", src)


# --------------------------------------------------------------- candidate build


def merge_sources(recs: list[PointRec], cap: int = 8) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    for rec in sorted(recs, key=lambda r: (r.source_type != "primary",
                                           -(r.cvss or 0))):
        name = rec.source_name
        if name in seen:
            continue
        seen.add(name)
        out.append({"source": name, "url": rec.url, "chunk_id": rec.chunk_id,
                    "type": rec.source_type})
        if len(out) >= cap:
            break
    return out


def build_candidate(pkey: str, cve: str, recs: list[PointRec],
                    asset: Asset) -> Candidate:
    vv = version_verdict(pkey, asset.version, recs)
    dv = distro_verdict(asset, recs)
    kev = any(r.kev for r in recs)
    cvss = max((r.cvss for r in recs if r.cvss is not None), default=None)
    sev = next((r.severity for r in recs if r.severity), None)
    title = next((r.title for r in recs if r.title), "")
    desc = next((r.description for r in recs if r.description), "")
    vtypes: list[str] = []
    cwes: list[str] = []
    fixedvers: list[str] = []
    for r in recs:
        for t in (r.payload.get("vulnerability_type") or []):
            if t not in vtypes:
                vtypes.append(t)
        for c in (r.payload.get("cwe") or []):
            if c not in cwes:
                cwes.append(c)
        for f in r.fixed:
            fv = f.get("version")
            plat = str(f.get("platform") or "").lower()
            if fv and plat in ("upstream", "maven", "pypi", "npm", "") \
                    and fv not in fixedvers:
                fixedvers.append(str(fv))

    verdict, why = vv.verdict, vv.why
    notes: list[str] = []
    # ancient-vague guard: the ONLY in-support is a vague "all versions" row
    # while the advisory explicitly fixed the CVE in a version the target
    # already passes (S01: CVE-2006..2016 openssh rows say "all", fixed in
    # 6.x/7.x, target runs 8.9p1). Never fires when a distro tracker row
    # exists (Ubuntu backport branches keep old CVEs genuinely vulnerable).
    if verdict == "uncertain" and asset.version \
            and dv.status in (None, "unknown") and not dv.fixed_version:
        if not any(("ubuntu" in (r.source_name or "").lower()
                    or "debian" in (r.source_name or "").lower())
                   for r in recs):
            fx = [str(f.get("version")) for r in recs for f in r.fixed
                  if str(f.get("platform") or "").lower()
                  in ("", "upstream", "maven", "pypi", "npm")
                  and f.get("version")
                  and str(f.get("version")).lower() not in JUNK_VERSIONS]
            fx = [x for x in fx if x[:1].isdigit() and "." in x]
            try:
                if fx and versions.vercmp(
                        asset.version, max(fx, key=versions.vercmp)) >= 0:
                    verdict = "out_of_range"
                    why = (f"{asset.version} already past the explicit fix "
                           f"{max(fx, key=versions.vercmp)}; only a vague "
                           "'all versions' row remains")
            except Exception:
                pass
    # cross-source disagreement: one trusted source says in-range, another
    # trusted source's owned ranges exclude the target
    if asset.version and vv.verdict == "in_range":
        excl_srcs = set()
        for r, rec in _owned_ranges(pkey, recs):
            if _usable(r) and not _is_junk_singleton(r) \
                    and not _contains(r, asset.version, dpkg=False):
                excl_srcs.add(rec.source_name)
        incl_srcs = {rec.source_name for r, rec in _owned_ranges(pkey, recs)
                     if _usable(r) and _contains(r, asset.version, dpkg=False)}
        diff = excl_srcs - incl_srcs
        if diff:
            notes.append(
                f"sources disagree on the version range for {asset.version}: "
                f"{', '.join(sorted(incl_srcs))} covers it, "
                f"{', '.join(sorted(diff))} does not")

    if dv.status in ("fixed", "not_affected") and vv.verdict in ("in_range", "uncertain"):
        verdict = "distro_fixed"
        why = dv.note
    elif dv.status == "vulnerable" and vv.verdict == "in_range":
        why += f"; {dv.note}"
    elif dv.status == "unknown" and vv.verdict == "in_range":
        why += f"; {dv.note}"
        if dv.note:
            notes.append(dv.note)

    return Candidate(
        cve=cve, verdict=verdict, why=why, cvss=cvss, kev=kev,
        exploit=any(r.exploit for r in recs),
        severity=sev,
        title=title, description=desc[:1500], vuln_types=vtypes[:6],
        cwe=cwes[:6], sources=merge_sources(recs), ranges_seen=vv.ranges_seen,
        distro_fixed_version=dv.fixed_version, distro_status=dv.status,
        conflict_notes=notes, fixed_versions=fixedvers[:6],
        singletons_only=False, points=recs)


def build_candidates(client, asset: Asset) -> list[Candidate]:
    """Version-match every KB CVE of the asset's product against the asset."""
    idx = index_for(client, asset.product_key)
    out: list[Candidate] = []
    for cve, recs in idx.by_cve.items():
        out.append(build_candidate(asset.product_key, cve, recs, asset))
    order = {"in_range": 0, "uncertain": 1, "unknown_version": 1, "no_range": 2,
             "out_of_range": 3, "distro_fixed": 4}
    out.sort(key=lambda c: (order.get(c.verdict, 5), -(c.cvss or 0),
                            not c.kev, c.cve))
    return out


def get_candidate(client, asset: Asset, cve: str) -> Candidate | None:
    idx = index_for(client, asset.product_key)
    recs = idx.by_cve.get(cve)
    if not recs:
        return None
    return build_candidate(asset.product_key, cve, recs, asset)


def search_kb(client, query: str, product_key: str | None = None,
              limit: int = 8) -> list[dict]:
    """Hybrid (dense+sparse+RRF) search over the KB, optionally product-scoped."""
    from kb import qdrant_store as qs
    flt = None
    if product_key:
        flt = models.Filter(must=[models.FieldCondition(
            key="product_key", match=models.MatchValue(value=product_key))])
    hits = qs.hybrid_search(client, query, limit=limit, qfilter=flt)
    out = []
    for h in hits:
        pl = h.payload or {}
        out.append({
            "chunk_id": f"{pl.get('product_key')}:{pl.get('record_id')}",
            "cve": pl.get("cve_id"), "source": pl.get("source_name"),
            "url": pl.get("source_url"),
            "title": pl.get("document_title") or pl.get("title"),
            "text": (pl.get("description") or "")[:450]})
    return out


def point_by_chunk(client, chunk_id: str) -> dict | None:
    """Read one point by chunk id 'product:record_id' (for source provenance)."""
    product, _, rid = chunk_id.partition(":")
    rec_id = rid or chunk_id
    flt = models.Filter(must=[
        models.FieldCondition(key="record_id", match=models.MatchValue(value=rec_id))])
    if product and product != "?":
        flt.must.insert(0, models.FieldCondition(
            key="product_key", match=models.MatchValue(value=product)))
    pts, _ = client.scroll(collection_name=config.QDRANT_COLLECTION,
                           scroll_filter=flt, with_payload=True, limit=1)
    if not pts:
        return None
    pl = pts[0].payload or {}
    return {"chunk_id": chunk_id, "cve": pl.get("cve_id"),
            "source": pl.get("source_name"), "url": pl.get("source_url"),
            "title": pl.get("document_title") or pl.get("title"),
            "text": (pl.get("description") or "")[:1200],
            "raw_ref": pl.get("raw_ref")}


def _doc_key(pl: dict) -> str:
    return (pl.get("document_id") or pl.get("source_url")
            or pl.get("document_title") or pl.get("record_id") or "?")


def list_documents(client, q: str | None = None,
                   product_key: str | None = None, limit: int = 30) -> list[dict]:
    """Group KB points into source DOCUMENTS (source x document_id/url);
    the explorer opens one and sees its chunks (chunk unit = one normalized
    CVE record collected from that document)."""
    must = []
    if product_key:
        must.append(models.FieldCondition(key="product_key",
                                          match=models.MatchValue(value=product_key)))
    flt = models.Filter(must=must) if must else None
    docs: dict[str, dict] = {}

    def add(pl: dict) -> None:
        key = f"{pl.get('source_name')}|{_doc_key(pl)}"
        e = docs.setdefault(key, {
            "document": key, "source": pl.get("source_name"),
            "url": pl.get("source_url"),
            "title": pl.get("document_title") or pl.get("product"),
            "cve": pl.get("cve_id"), "cves": [], "chunks": 0})
        e["chunks"] += 1
        if pl.get("cve_id") and pl["cve_id"] not in e["cves"]:
            e["cves"].append(pl["cve_id"])

    if q:
        for h in search_kb(client, q, product_key=product_key, limit=50):
            pl = _payload_for_chunk(client, h["chunk_id"])
            if pl:
                add(pl)
    else:
        off, scanned = None, 0
        while True:
            pts, off = client.scroll(collection_name=config.QDRANT_COLLECTION,
                                     scroll_filter=flt, with_payload=True,
                                     limit=64, offset=off)
            scanned += len(pts)
            for pt in pts:
                add(pt.payload or {})
            if off is None or len(docs) >= limit * 3 or scanned >= 6000:
                break
    return list(docs.values())[:limit]


def _payload_for_chunk(client, chunk_id: str) -> dict | None:
    product, _, rid = (chunk_id or "").partition(":")
    flt = models.Filter(must=[
        models.FieldCondition(key="record_id", match=models.MatchValue(value=rid))])
    if product and product != "?":
        flt.must.insert(0, models.FieldCondition(
            key="product_key", match=models.MatchValue(value=product)))
    pts, _ = client.scroll(collection_name=config.QDRANT_COLLECTION,
                           scroll_filter=flt, with_payload=True, limit=1)
    return (pts[0].payload if pts else None)


def document_of_chunk(client, chunk_id: str) -> dict | None:
    """Resolve the document key of one chunk, then open the whole document."""
    pl = _payload_for_chunk(client, chunk_id)
    if not pl:
        return None
    key = f"{pl.get('source_name')}|{_doc_key(pl)}"
    return read_document(client, key)


def read_document(client, doc_key: str) -> dict | None:
    """Open one document: every chunk collected from it, in order, with text
    + metadata - the 'open a document and see chunk borders' requirement."""
    src, _, did = (doc_key or "").partition("|")
    if not did:
        return None
    must = [models.FieldCondition(key="source_name",
                                  match=models.MatchValue(value=src)),
            models.Filter(
                should=[models.FieldCondition(key="document_id",
                                              match=models.MatchValue(value=did)),
                        models.FieldCondition(key="source_url",
                                              match=models.MatchValue(value=did)),
                        models.FieldCondition(key="document_title",
                                              match=models.MatchValue(value=did))])]
    flt = models.Filter(must=must)
    out, off, scanned = [], None, 0
    while True:
        pts, off = client.scroll(collection_name=config.QDRANT_COLLECTION,
                                 scroll_filter=flt, with_payload=True,
                                 limit=48, offset=off)
        scanned += len(pts)
        for pt in pts:
            pl = pt.payload or {}
            if _doc_key(pl) != did:
                continue
            out.append({
                "chunk_id": f"{pl.get('product_key')}:{pl.get('record_id')}",
                "record_id": pl.get("record_id"),
                "cve": pl.get("cve_id"),
                "product_key": pl.get("product_key"),
                "url": pl.get("source_url"),
                "doc_title": pl.get("document_title"),
                "retrieved_at": pl.get("retrieved_at"),
                "raw_ref": pl.get("raw_ref"),
                "cvss": pl.get("cvss_score"), "severity": pl.get("severity"),
                "kev": bool(pl.get("cisa_kev") or pl.get("known_exploited")),
                "ranges": len(pl.get("affected_ranges") or []),
                "fixed": [f.get("version") for f in (pl.get("fixed") or [])][:8],
                "text": pl.get("description") or ""})
        if off is None:
            break
    out.sort(key=lambda c: c["record_id"] or "")
    if not out:
        return None
    return {"document": doc_key, "source": src,
            "url": out[0].get("url"), "title": out[0].get("doc_title"),
            "chunks": out}
