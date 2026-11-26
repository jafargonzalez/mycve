"""Deterministic asset recognition from messy profile text / artifacts.

No LLM here on purpose: product + version recognition must be reproducible and
explainable (the report's `assets[]` needs the exact input fragment it matched,
with a confidence). The LLM agent may override via `set_asset`, but the
baseline uses this module alone.

Evidence ids produced here follow the convention used in reports:
"profile:banner", "profile:http_header:80", "profile:os", ...
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .products import PRODUCTS, BY_KEY

UBUNTU_CODENAMES = {
    "18.04": "bionic", "20.04": "focal", "22.04": "jammy", "22.10": "kinetic",
    "23.04": "lunar", "23.10": "mantic", "24.04": "noble", "24.10": "oracular",
    "25.04": "plucky", "25.10": "questing",
}

# artifact kinds that carry a trustworthy product/version signal, best first
_STRONG = ("http_header", "app_version", "page_footer", "banner", "package",
           "http_title", "http_path", "os", "open_port")


@dataclass
class Evidence:
    id: str
    kind: str
    value: str
    port: str | None = None

    def as_dict(self) -> dict:
        d = {"id": self.id, "kind": self.kind, "value": self.value}
        if self.port:
            d["port"] = self.port
        return d


@dataclass
class Asset:
    product_key: str
    product: str = ""
    vendor: str = ""
    version: str | None = None              # upstream version, e.g. 8.9p1 / 13.1-48.47
    package_version: str | None = None      # distro package version, e.g. 1:8.9p1-3ubuntu0.10
    os_name: str | None = None
    os_codename: str | None = None
    confidence: float = 0.5
    matched_from: str | None = None         # evidence id used for the product
    version_from: str | None = None         # evidence id used for the version
    cpe: str | None = None
    extra: dict = field(default_factory=dict)

    @property
    def is_distro(self) -> bool:
        return bool(self.os_name and "ubuntu" in self.os_name.lower())

    def as_dict(self) -> dict:
        return {"input": self.matched_from or "", "product": self.product,
                "version": self.version, "cpe": self.cpe,
                "confidence": round(self.confidence, 2)}


# ------------------------------------------------------------------ extraction

# (product_key, pattern, version-group) — tried on every artifact value + text
_VERSION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("openssh", re.compile(r"openssh[_/ v]*?(\d+\.\d+p\d+[a-z]?)", re.I)),
    ("httpd", re.compile(r"apache[/ _](\d+\.\d+\.\d+)", re.I)),
    ("httpd", re.compile(r"httpd[/ _](\d+\.\d+\.\d+)", re.I)),
    ("nginx", re.compile(r"nginx[/ _](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("tomcat", re.compile(r"tomcat[/ _]?(\d+\.\d+\.\d+)", re.I)),
    ("confluence", re.compile(r"confluence[ for ]*(?:server[/ data center]*[ and]*[ data center]*)?\s*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jira", re.compile(r"jira[ a-z]*?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jenkins", re.compile(r"(?:x-jenkins|jenkins)[/: ]+(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("gitlab", re.compile(r"gitlab(?: (?:community edition|enterprise edition|ultimate))? *(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("teamcity", re.compile(r"(?:teamcity[ ,]*?(?:version)?\s*|version\s+)(20\d\d\.\d+(?:\.\d+)?)", re.I)),
    ("grafana", re.compile(r"grafana[/ _ v]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("activemq", re.compile(r"activemq[/ _ v]*(\d+\.\d+\.\d+)", re.I)),
    ("fortios", re.compile(r"fortios[ v]*?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("netscaler", re.compile(r"ns\s*(\d+\.\d+)\s*build\s*([\d.]+)", re.I)),
    ("ivanti-ics", re.compile(r"(?:connect secure|pulse secure)[ v]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("panos", re.compile(r"(?:pan-?os)[ v]*(\d+\.\d+(?:\.\d+)?|[\dhx.]+)", re.I)),
    ("wordpress", re.compile(r"wordpress[/ _ v]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("drupal", re.compile(r"drupal[ v]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("joomla", re.compile(r"joomla[! v]*(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("exchange", re.compile(r"exchange server[ ]*(\d+\.\d+(?:\.\d+)?)", re.I)),
]

# generic "1.2.3" fallback, used only when the product is already known
_GENERIC_VER = re.compile(r"\b(\d+\.\d+(?:\.\d+){1,3}(?:[a-z]\d*)?)\b")
# debian/dpkg package version: [epoch:]upstream-revision, upstream MUST start with
# a digit and the revision must carry a distro marker (otherwise the OpenSSH
# banner "8.9p1 Ubuntu-3ubuntu0.6" or "X-Hudson" would be mistaken for a package).
_DISTRO_REV = r"(?:ubuntu|deb\d|el\d|ds\d|\+esm|~)"
_PKG_VER = re.compile(
    r"\b((?:\d+:)?\d[\w.+~]*-(?:\d+:)?[\w.+~]*" + _DISTRO_REV + r"[\w.+~]*)", re.I)
_UBUNTU_OS = re.compile(r"ubuntu\s*(\d\d\.\d\d)", re.I)
_SERVER_HDR = re.compile(r"server:\s*([a-z0-9._-]+)/([0-9][\w.]*)", re.I)


def parse_artifacts(artifacts: list | None) -> list[Evidence]:
    """Normalise profile artifacts (or free text lines) into evidence items."""
    out: list[Evidence] = []
    seen: set[str] = set()
    for i, a in enumerate(artifacts or []):
        if isinstance(a, str):
            kind, value, port = "text", a, None
        elif isinstance(a, dict):
            kind = str(a.get("type") or a.get("kind") or "artifact")
            value = str(a.get("value") or a.get("text") or "")
            port = str(a.get("port")) if a.get("port") is not None else None
        else:
            continue
        if not value.strip():
            continue
        base = f"profile:{kind}" + (f":{port}" if port else "")
        eid = base if base not in seen else f"{base}#{i}"
        seen.add(eid)
        out.append(Evidence(eid, kind, value.strip(), port))
    return out


def _product_of(text: str) -> tuple[str | None, str]:
    """Return (product_key, matched pattern) for a text fragment."""
    low = text.lower()
    best: tuple[str, int] | None = None
    for p in PRODUCTS:
        for pat in p.banner_patterns:
            if pat in low:
                n = len(pat)
                if best is None or n > best[1]:
                    best = (p.key, n)
    return (best[0], best[0] or "") if best else (None, "")


def recognize(text: str, artifacts: list | None = None) -> Asset:
    """Recognise the primary product/version/OS from a messy profile."""
    ev = parse_artifacts(artifacts)
    # also expose the whole free text as one evidence item
    if text and text.strip():
        ev.insert(0, Evidence("profile:input_text", "input_text", text.strip()))
    return recognize_evidence(ev)


def recognize_evidence(ev: list[Evidence]) -> Asset:
    # ---- 1. product: prefer strong artifact kinds, longer pattern match
    scored: list[tuple[float, Evidence, str]] = []
    for e in ev:
        key, _ = _product_of(e.value)
        if not key:
            continue
        strength = 1.0 - 0.08 * min(_STRONG.index(e.kind), 8) if e.kind in _STRONG else 0.45
        bonus = 0.15 if e.kind in ("http_header", "app_version", "banner", "page_footer") else 0.0
        scored.append((strength + bonus, e, key))
    scored.sort(key=lambda t: -t[0])

    if not scored:                        # last resort: any product mention
        key, _ = _product_of(" ".join(e.value for e in ev))
        if not key:
            return Asset(product_key="unknown", product="unknown", confidence=0.05)
        return Asset(product_key=key, product=BY_KEY[key].name,
                     vendor=_vendor(BY_KEY[key].name), confidence=0.2)

    _, prod_ev, pkey = scored[0]
    prod = BY_KEY[pkey]
    values = [e.value for e in ev]
    joined = " \n ".join(values)

    # ---- 2. version: product-specific pattern first, then generic on product lines
    # (artifacts are preferred over the free-text blob so that evidence ids in
    #  reports point at the concrete artifact, e.g. profile:banner:22)
    ev_pref = [e for e in ev if e.kind != "input_text"] + \
              [e for e in ev if e.kind == "input_text"]
    version: str | None = None
    ver_ev: Evidence | None = None
    for e in ev_pref:
        for k, rx in _VERSION_PATTERNS:
            if k != pkey:
                continue
            m = rx.search(e.value)
            if m:
                if k == "netscaler" and m.lastindex == 2:
                    version = f"{m.group(1)}-{m.group(2)}"
                else:
                    version = m.group(1)
                ver_ev = e
                break
        if version:
            break
    if version is None:                   # Server: Product/x.y.z header form
        for e in ev_pref:
            m = _SERVER_HDR.search(e.value)
            if m and _product_of(m.group(0))[0] == pkey:
                version, ver_ev = m.group(2), e
                break
    if version is None:                   # generic: version token inside product evidence
        for e in ev_pref:
            if _product_of(e.value)[0] != pkey and e.kind != "input_text":
                continue
            m = _GENERIC_VER.search(e.value)
            if m:
                version, ver_ev = m.group(1), e
                break

    # ---- 3. distro package version + OS
    package_version: str | None = None
    pkg_ev: Evidence | None = None
    for e in ev:
        if e.kind == "input_text" and len(ev) > 1:
            continue
        m = _PKG_VER.search(e.value)
        if m:
            package_version, pkg_ev = m.group(1), e
            break
    if package_version is None:
        m = _PKG_VER.search(joined)
        if m:
            package_version = m.group(1)

    os_name = os_codename = None
    os_ev = None
    m = _UBUNTU_OS.search(joined)
    if m:
        os_name = "Ubuntu " + m.group(1)
        os_codename = UBUNTU_CODENAMES.get(m.group(1))
        os_ev = next((e for e in ev if _UBUNTU_OS.search(e.value)), None)

    # banner form "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" -> the trailing token is the
    # debian revision of the running binary (NOT the installed package version)
    banner_rev = None
    if version:
        mb = re.search(re.escape(version) + r"[ -]+([A-Za-z]+-[\w.]+)", joined)
        if mb:
            banner_rev = mb.group(1)

    conf = 0.5
    if prod_ev.kind in ("http_header", "app_version", "banner", "page_footer"):
        conf += 0.25
    if version:
        conf += 0.2
    if package_version:
        conf += 0.05
    conf = min(conf, 0.98)

    cpe = None
    if version:
        cpe = (f"cpe:2.3:a:{prod.cpe_criteria[0].split(':')[3]}:"
               f"{prod.cpe_criteria[0].split(':')[4]}:{version}:*:*:*:*:*:*:*")

    a = Asset(product_key=pkey, product=prod.name, vendor=_vendor(prod.name),
              version=version, package_version=package_version,
              os_name=os_name, os_codename=os_codename, confidence=conf,
              matched_from=prod_ev.id, version_from=ver_ev.id if ver_ev else None,
              cpe=cpe)
    if banner_rev:
        a.extra["banner_revision"] = banner_rev
    if os_ev:
        a.extra["os_from"] = os_ev.id
    return a


def _vendor(name: str) -> str:
    return name.split()[0] if name else ""


def codename_for(os_name: str | None) -> str | None:
    for ver, code in UBUNTU_CODENAMES.items():
        if ver in (os_name or ""):
            return code
    return None
