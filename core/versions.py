"""Deterministic version comparison and range matching.

Two comparators:
- `dpkg_vercmp`: Debian policy algorithm (used for Ubuntu/Debian packages,
  where a backport changes the debian revision but not the upstream version).
- `vercmp`: generic dotted/alphanumeric comparison for application versions
  (2.4.49, 8.9p1, 13.1-48.47, 7.10.2, 2023.11.3, ...).

A `Range` models an applicability interval with inclusive/exclusive bounds as
expressed by CPE `versionStartIncluding/Excluding` and `versionEnd*`.
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass

# -------------------------------------------------------------------------- dpkg

def _ord_nonnum(c: str) -> int:
    """Order of a non-digit char per Debian policy: ~ < '' < letters < others."""
    if c == "":
        return 0
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        # compare the non-digit prefixes char by char
        while True:
            ca = a[i] if i < len(a) else ""
            cb = b[j] if j < len(b) else ""
            if ca.isdigit() or cb.isdigit():
                break
            oa, ob = _ord_nonnum(ca), _ord_nonnum(cb)
            if oa != ob:
                return -1 if oa < ob else 1
            if ca == "" and cb == "":
                break
            if ca != "":
                i += 1
            if cb != "":
                j += 1
        # compare the numeric blocks as integers
        na = ""
        while i < len(a) and a[i].isdigit():
            na += a[i]
            i += 1
        nb = ""
        while j < len(b) and b[j].isdigit():
            nb += b[j]
            j += 1
        ia = int(na) if na else 0
        ib = int(nb) if nb else 0
        if ia != ib:
            return -1 if ia < ib else 1
    return 0


def _cmp_epoch(a: str, b: str) -> int:
    ia = int(a) if a.isdigit() else 0
    ib = int(b) if b.isdigit() else 0
    return -1 if ia < ib else (1 if ia > ib else 0)


@functools.lru_cache(maxsize=40000)
def dpkg_vercmp(a: str, b: str) -> int:
    """Return -1/0/1 comparing two Debian version strings (epoch:upstream-rev)."""
    a, b = a.strip(), b.strip()
    ea = a.split(":", 1)[0] if ":" in a else ""
    ua = a.split(":", 1)[1] if ":" in a else a
    eb = b.split(":", 1)[0] if ":" in b else ""
    ub = b.split(":", 1)[1] if ":" in b else b
    c = _cmp_epoch(ea, eb)
    if c:
        return c
    # upstream = everything before the last '-', revision after it
    up, _, reva = ua.rpartition("-")
    if not up:
        up, reva = ua, ""
    vp, _, revb = ub.rpartition("-")
    if not vp:
        vp, revb = ub, ""
    c = _cmp_part(up, vp)
    if c:
        return c
    return _cmp_part(reva, revb)


def dpkg_lt(a, b): return dpkg_vercmp(a, b) < 0
def dpkg_le(a, b): return dpkg_vercmp(a, b) <= 0
def dpkg_gt(a, b): return dpkg_vercmp(a, b) > 0
def dpkg_ge(a, b): return dpkg_vercmp(a, b) >= 0


# ----------------------------------------------------------------------- generic
_SPLIT = re.compile(r"[._\-+~ ]+")


def _key_generic(v: str):
    out = []
    for tok in _SPLIT.split(v.strip().lower()):
        if not tok:
            continue
        if tok.isdigit():
            out.append((1, int(tok), ""))
        else:
            m = re.match(r"^(\d+)(.*)$", tok)
            if m:
                out.append((1, int(m.group(1)), m.group(2)))
            else:
                out.append((0, 0, tok))
    return tuple(out)


@functools.lru_cache(maxsize=40000)
def vercmp(a: str, b: str) -> int:
    ka, kb = _key_generic(a), _key_generic(b)
    if ka == kb:
        return 0
    return -1 if ka < kb else 1


def ver_lt(a, b): return vercmp(a, b) < 0
def ver_le(a, b): return vercmp(a, b) <= 0
def ver_gt(a, b): return vercmp(a, b) > 0
def ver_ge(a, b): return vercmp(a, b) >= 0


# ------------------------------------------------------------------------- ranges
@dataclass(frozen=True)
class Range:
    start: str | None = None
    start_incl: bool = True
    end: str | None = None
    end_incl: bool = True
    equals: str | None = None
    use_dpkg: bool = False

    def cmp(self, a: str, b: str) -> int:
        return dpkg_vercmp(a, b) if self.use_dpkg else vercmp(a, b)

    def contains(self, version: str) -> bool:
        if not version:
            return False
        if self.equals is not None:
            return self.cmp(version, self.equals) == 0
        if self.start is not None:
            c = self.cmp(version, self.start)
            if c < 0 or (c == 0 and not self.start_incl):
                return False
        if self.end is not None:
            c = self.cmp(version, self.end)
            if c > 0 or (c == 0 and not self.end_incl):
                return False
        if self.start is None and self.end is None and self.equals is None:
            return True  # "all versions"
        return True


def parse_version_string(v: str) -> tuple[str, str]:
    """Extract (upstream, debian_revision) from a banner/package version like
    '8.9p1 Ubuntu-3ubuntu0.6' or '1:8.9p1-3ubuntu0.10'.

    Returns (version, '') when no revision can be found."""
    v = v.strip()
    parts = v.split(None, 1)
    if len(parts) == 2:  # space-separated, e.g. '8.9p1 Ubuntu-3ubuntu0.6'
        up, rev = parts
        rev = rev.split("-", 1)[-1] if "-" in rev else rev
        return up, rev
    if "-" in v:  # '8.9p1-3ubuntu0.10'
        up, _, rev = v.rpartition("-")
        return up, rev
    return v, ""


if __name__ == "__main__":  # tiny smoke
    assert dpkg_lt("1:8.9p1-3ubuntu0.6", "1:8.9p1-3ubuntu0.10")  # numeric rev
    assert dpkg_lt("1.18.0-6ubuntu14", "1.18.0-6ubuntu14.4")
    assert dpkg_lt("1.0~rc1", "1.0")
    assert ver_le("2.4.49", "2.4.50")
    assert ver_lt("13.1-48.47", "13.1-49")
    r = Range(start="2.4.49", end="2.4.49")
    assert r.contains("2.4.49") and not r.contains("2.4.48")
    print("versions smoke ok")
