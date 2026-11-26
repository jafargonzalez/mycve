"""Deterministic matching engine (no LLM).

For one asset (product + version [+ os]) it answers:
  - which KB CVEs match by version range
  - is a distro backport already applied? (Ubuntu tracker)
  - do two sources disagree about the version range?

All logic here is pure and unit-testable.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from . import kb
from .versions import Range, dpkg_ge, ver_le, vercmp, parse_version_string


@dataclass
class Asset:
    product_key: str
    product: str = ""
    version: str | None = None          # upstream version, e.g. 8.9p1
    package_version: str | None = None  # full distro pkg ver, e.g. 1:8.9p1-3ubuntu0.6
    os: str | None = None               # e.g. "Ubuntu 22.04"
    confidence: float = 0.5

    @property
    def is_distro(self) -> bool:
        return bool(self.os and "ubuntu" in self.os.lower())


@dataclass
class Match:
    cve: str
    in_range: bool
    why: str
    source_of_range: str = ""
    fixed_version: str | None = None        # upstream fixed
    distro_fixed: str | None = None         # backported package version
    backport_fixed: bool | None = None      # True/False/None(unknown)
    conflicts: list[str] = field(default_factory=list)


def ranges_from_row(row: tuple) -> list[Range]:
    """Build Range objects from a cves row (cpe_matches JSON)."""
    cpe_matches = json.loads(row[5] or "[]")
    out: list[Range] = []
    for m in cpe_matches:
        if m.get("constraint"):
            continue
        if m.get("ecosystem"):  # GHSA style: ">=x, <y" plus first_patched
            vr = m.get("version") or ""
            r = _parse_ghsa_range(vr)
            if r:
                out.append(r)
            continue
        out.append(Range(
            start=m.get("versionStartIncluding") or m.get("versionStartExcluding"),
            start_incl="versionStartIncluding" in m,
            end=m.get("versionEndIncluding") or m.get("versionEndExcluding"),
            end_incl="versionEndIncluding" in m,
            equals=m.get("version"),
        ))
    return out


def _parse_ghsa_range(spec: str) -> Range | None:
    """GHSA strings like '>= 2.4.49, < 2.4.50' or '<= 1.2.3'."""
    if not spec:
        return None
    r = Range()
    parts = [p.strip() for p in spec.split(",")]
    found = False
    for p in parts:
        m = re.match(r"(>=|<=|>|<|=)?\s*([\w.\-+]+)", p)
        if not m:
            continue
        op, ver = m.group(1) or "=", m.group(2)
        if op == ">=":
            r = Range(start=ver, start_incl=True, end=r.end, end_incl=r.end_incl)
            found = True
        elif op == ">":
            r = Range(start=ver, start_incl=False, end=r.end, end_incl=r.end_incl)
            found = True
        elif op == "<=":
            r = Range(start=r.start, start_incl=r.start_incl, end=ver, end_incl=True)
            found = True
        elif op == "<":
            r = Range(start=r.start, start_incl=r.start_incl, end=ver, end_incl=False)
            found = True
        elif op == "=":
            r = Range(equals=ver)
            found = True
    return r if found else None


def upstream_fixed(matches: list[dict]) -> str | None:
    """Smallest known patched version (GHSA first_patched / NVD versionEndExcluding)."""
    from .versions import vercmp
    cands = []
    for m in matches:
        if m.get("first_patched"):
            cands.append(m["first_patched"])
        if m.get("versionEndExcluding"):
            cands.append(m["versionEndExcluding"])
    if not cands:
        return None
    best = cands[0]
    for c in cands[1:]:
        if vercmp(c, best) < 0:
            best = c
    return best


def distro_fixed_version(con, cve_id: str, release_codename: str,
                         src_package: str) -> tuple[str | None, str | None]:
    """Return (status, fixed_version) from Ubuntu tracker."""
    row = con.execute(
        "SELECT status, fixed_version FROM distro_status "
        "WHERE cve_id=? AND distro='ubuntu' AND release=? AND src_package=?",
        (cve_id, release_codename, src_package)).fetchone()
    return (row[0], row[1]) if row else (None, None)


UBUNTU_CODENAMES = {
    "18.04": "bionic", "20.04": "focal", "22.04": "jammy",
    "23.10": "mantic", "24.04": "noble", "24.10": "oracular",
    "25.04": "plucky", "25.10": "questing",
}


def codename_for(os_name: str) -> str | None:
    for ver, code in UBUNTU_CODENAMES.items():
        if ver in (os_name or ""):
            return code
    return None


def match_asset(con, asset: Asset, candidate_cves: list[str] | None = None,
                max_cves: int = 200) -> list[Match]:
    """Version-match every CVE of the asset's product."""
    matches: list[Match] = []
    q = "SELECT id, description, cvss, sources, raw, cpe_matches FROM cves WHERE product_key=?"
    args: list = [asset.product_key]
    if candidate_cves:
        q += f" AND id IN ({','.join('?' * len(candidate_cves))})"
        args += candidate_cves
    q += " ORDER BY COALESCE(cvss,0) DESC LIMIT ?"
    args.append(max_cves)

    upstream = asset.version or (parse_version_string(asset.package_version)[0]
                                 if asset.package_version else None)
    code = codename_for(asset.os or "") if asset.is_distro else None
    from .products import BY_KEY
    apt_pkgs = BY_KEY[asset.product_key].apt_source_packages if asset.product_key in BY_KEY else ()

    for cid, desc, cvss, sources, raw, cpe_json in con.execute(q, args):
        cpe_matches = json.loads(cpe_json or "[]")
        ranges = ranges_from_row((cid, desc, cvss, sources, raw, cpe_json))
        in_range = False
        why = ""
        src_of = ""
        for rng in ranges:
            if upstream and rng.contains(upstream):
                in_range = True
                why = f"{upstream} in range"
                src_of = _range_source(cid, sources)
                break
        conflicts: list[str] = []

        # Ubuntu backport check: even if upstream version is in range, the
        # distro package may already carry the fix.
        backport_fixed: bool | None = None
        distro_fix: str | None = None
        if in_range and code and apt_pkgs and asset.package_version:
            best: tuple[str | None, str | None] = (None, None)
            for pkg in apt_pkgs:
                st, fv = distro_fixed_version(con, cid, code, pkg)
                if fv:
                    best = (st, fv)
                    break
                if st == "not-affected":
                    best = ("not-affected", None)
                    break
            st, fv = best
            if fv:
                distro_fix = fv
                try:
                    backport_fixed = dpkg_ge(asset.package_version, fv)
                except Exception:
                    backport_fixed = None
                conflicts.append(
                    f"NVD range says vulnerable; Ubuntu {code} fixed at {fv}")
            elif st == "not-affected":
                backport_fixed = True
                conflicts.append(f"Ubuntu {code}: not-affected")

        matches.append(Match(
            cve=cid, in_range=in_range,
            why=why or ("version unknown" if not upstream else "outside range"),
            source_of_range=src_of,
            fixed_version=upstream_fixed(cpe_matches),
            distro_fixed=distro_fix,
            backport_fixed=backport_fixed,
            conflicts=conflicts,
        ))
    return matches


def _range_source(cve_id: str, sources: str | None) -> str:
    try:
        s = json.loads(sources or "[]")
    except json.JSONDecodeError:
        s = []
    return " + ".join(s) if s else "NVD"
