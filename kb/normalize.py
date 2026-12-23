"""Rule-based (regex + lookup table) normalizers for vulnerability records.

Approved scope (exactly six normalizers, nothing else):
    N1 date            -> "YYYY-MM-DD"
    N2 package         -> strip "n/a:" style placeholders
    N3 version         -> structured range from prose / symbolic strings
    N4 cwe             -> "CWE-<int>" canonical form
    N5 boolean         -> true / false / None
    N6 vulnerability_type -> keyword extraction from free text

Hard rules:
- pure `re` + static dicts: no models, no heuristics beyond the tables below;
- input records are NEVER modified: everything is returned in a separate dict;
- every value carries the id of the rule that produced it, so a rule change can
  be traced / replayed;
- when no rule matches, the value is `None` and the rule is `*_unparsed`
  (the raw string stays available in the original record).
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------- N1

_DATE = re.compile(r"^\s*(\d{4})-(\d{2})-(\d{2})")
_DATE_COMPACT = re.compile(r"^\s*(\d{4})(\d{2})(\d{2})(?![\d])")


def norm_date(value):
    """'2020-09-10T00:00:00.000Z' / '2020-09-10' / '20200910' -> '2020-09-10'.

    Returns (value, rule). Unknown formats stay None (never guessed).
    """
    if not value or not isinstance(value, str):
        return None, "N1.date_absent"
    m = _DATE.match(value)
    if m:
        y, mo, d = m.groups()
        if 1 <= int(mo) <= 12 and 1 <= int(d) <= 31:
            return f"{y}-{mo}-{d}", "N1.r1_iso"
    m = _DATE_COMPACT.match(value)
    if m:
        y, mo, d = m.groups()
        if 1 <= int(mo) <= 12 and 1 <= int(d) <= 31:
            return f"{y}-{mo}-{d}", "N1.r2_compact"
    return None, "N1.date_unparsed"


# --------------------------------------------------------------------------- N2

_NA = re.compile(r"^\s*(?:n/?a|none|unknown|null|not\s+applicable)\s*[:\-|]\s*(.+?)\s*$",
                 re.I)
_NA_ONLY = re.compile(r"^\s*(?:n/?a|none|unknown|null|not\s+applicable)\s*$", re.I)


def norm_package(value):
    """'n/a:Apache ActiveMQ' -> 'Apache ActiveMQ'; 'n/a' -> None."""
    if value is None or not isinstance(value, str) or not value.strip():
        return None, "N2.package_absent"
    m = _NA.match(value)
    if m:
        return m.group(1) or None, "N2.r1_strip_na"
    if _NA_ONLY.match(value):
        return None, "N2.r2_na_only"
    return value.strip(), "N2.r3_asis"


# --------------------------------------------------------------------------- N4

_CWE = re.compile(r"CWE-0*(\d+)", re.I)


def norm_cwe(values):
    """['CWE-022: Path Traversal'] -> (['CWE-22'], rule)."""
    out, rules = [], set()
    if isinstance(values, str):
        values = [values]
    for v in values or []:
        if not isinstance(v, str):
            continue
        for m in _CWE.finditer(v):
            c = f"CWE-{int(m.group(1))}"
            if c != "CWE-0" and c not in out:
                out.append(c)
                rules.add("N4.r1_cwe_token")
    if not out and values:
        rules.add("N4.cwe_unparsed")
    return out, ("N4.r1_cwe_token" if out else "N4.cwe_unparsed")


# --------------------------------------------------------------------------- N5

_TRUE = {"true", "yes", "y", "1", "known", "exploited", "active"}
_FALSE = {"false", "no", "n", "0", "none", "not exploited"}
_BOOL_RULES = {"true": "N5.r1_true", "false": "N5.r2_false",
               "null": "N5.r3_unknown"}


def norm_bool(value):
    """'Known' -> True, 'Unknown' -> None (unknown != false), 'yes' -> True."""
    if isinstance(value, bool):
        return value, _BOOL_RULES["true" if value else "false"]
    if value is None:
        return None, "N5.bool_absent"
    s = str(value).strip().lower()
    if s in _TRUE:
        return True, "N5.r1_true"
    if s in _FALSE:
        return False, "N5.r2_false"
    return None, "N5.r3_unknown"


# --------------------------------------------------------------------------- N3

# words that are never a version
_JUNK = {"all", "*", "?", "any", "n/a", "na", "none", "unknown", "unspecified",
         "various", "multiple", "tbd", "-", "x", "others", "everything"}
# a version-ish token: starts with a digit, may carry epoch/suffix characters
_VER = r"\d+[A-Za-z0-9._+\-~:!]*"
_RE_PAIR_GE_LT = re.compile(rf">=\s*({_VER})\s*,?\s*<\s*({_VER})")
_RE_PAIR_GE_LE = re.compile(rf">=\s*({_VER})\s*,?\s*<=\s*({_VER})")
_RE_LE = re.compile(rf"^\s*(?:<=|up to and including|\bis\s+at most)\s*({_VER})", re.I)
_RE_LT = re.compile(rf"(?:^|[\s,])<\s*({_VER})")
_RE_GE = re.compile(rf"(?:^|[\s,])>=\s*({_VER})")
_RE_GT = re.compile(rf"^\s*>\s*({_VER})")
_RE_PRIOR = re.compile(rf"(?i)\bprior\s+to\s+(?:version\s+)?v?({_VER})")
_RE_BEFORE = re.compile(rf"(?i)\bbefore\s+(?:version\s+)?v?({_VER})")
_RE_UPTO = re.compile(rf"(?i)\b(?:up\s+to|to)\s+(?:version\s+)?v?({_VER})")
_RE_THROUGH = re.compile(rf"(?i)\b({_VER})\s*(?:through|thru)\s*({_VER})")
_RE_EARLIER = re.compile(rf"(?i)\b({_VER})\s*(?:and\s+(?:earlier|before|prior)|\s*and\s+lower)")
_RE_SINCE = re.compile(rf"(?i)\b(?:since|starting\s+(?:with|from)|from|in)\s+(?:version\s+)?v?({_VER})")
_RE_SINGLE = re.compile(rf"^\s*v(?:ersion)?\s*({_VER})\s*$", re.I)
_RE_BARE = re.compile(rf"^\s*({_VER})\s*$")
_RE_DASH_SP = re.compile(rf"({_VER})\s+-\s+({_VER})")
_RE_CPE_ALL = re.compile(r"^\s*cpe:", re.I)
# a token that means "this string is prose / a platform name, not a version"
_WORD = re.compile(r"[A-Za-z]{3,}")
_STOPWORDS = {"version", "versions", "ver", "from", "into", "with", "the",
              "update", "and", "prior", "before", "through", "until", "earlier"}


def _has_prose(leftovers: str) -> bool:
    """True if non-version words remain, i.e. the string is prose/platform."""
    for t in _WORD.findall(leftovers):
        if t.lower() not in _STOPWORDS:
            return True
    return False


def parse_version(raw, platform=None, package=None, match_all=False):
    """Turn one raw version string into a structured range.

    Returns a dict with version_start / version_end (+ inclusive flags),
    status, platform, package, and the `rule` that produced it.
    """
    out = {"raw": raw, "version_start": None, "version_start_inclusive": False,
           "version_end": None, "version_end_inclusive": False,
           "match_all": bool(match_all), "platform": platform,
           "package": package, "rule": None, "confidence": "high"}

    def done(start, s_incl, end, e_incl, rule, raw_left, conf="high"):
        out.update(version_start=start, version_start_inclusive=s_incl,
                   version_end=end, version_end_inclusive=e_incl, rule=rule,
                   confidence=conf)
        return out

    if match_all:
        out["rule"] = "N3.r0_match_all"
        return out
    if not raw or not isinstance(raw, str) or not raw.strip():
        out["rule"] = "N3.r0_absent"
        out["match_all"] = True
        return out

    s = raw.strip()
    low = s.lower().strip(" .;:,")
    if low in _JUNK:
        out["rule"], out["match_all"] = "N3.r1_junk_word", True
        return out
    if _RE_CPE_ALL.match(s):
        out["rule"], out["match_all"] = "N3.r2_cpe_string", True
        return out

    if m := _RE_PAIR_GE_LT.search(s):
        return done(m.group(1), True, m.group(2), False, "N3.r3_ge_lt", s)
    if m := _RE_PAIR_GE_LE.search(s):
        return done(m.group(1), True, m.group(2), True, "N3.r3_ge_le", s)
    if m := _RE_PRIOR.search(s):
        return done(None, False, m.group(1), False, "N3.r4_prior_to", s)
    if m := _RE_BEFORE.search(s):
        return done(None, False, m.group(1), False, "N3.r4_before", s)
    if m := _RE_EARLIER.search(s):
        return done(None, False, m.group(1), True, "N3.r5_and_earlier", s)
    if m := _RE_THROUGH.search(s):
        return done(m.group(1), True, m.group(2), True, "N3.r6_through", s)
    if m := _RE_DASH_SP.search(s):
        return done(m.group(1), True, m.group(2), True, "N3.r6_dash_range", s)
    if m := _RE_LE.search(s):
        return done(None, False, m.group(1), True, "N3.r7_le", s)
    if m := _RE_LT.search(s):
        return done(None, False, m.group(1), False, "N3.r7_lt", s)
    if m := _RE_GE.search(s):
        return done(m.group(1), True, None, False, "N3.r8_ge", s)
    if m := _RE_GT.search(s):
        return done(m.group(1), False, None, False, "N3.r8_gt", s)
    if m := _RE_SINCE.search(s):
        return done(m.group(1), True, None, False, "N3.r9_since", s, "medium")
    if m := _RE_SINGLE.search(s):
        return done(m.group(1), True, m.group(1), True, "N3.r10_version_kw", s)
    if m := _RE_BARE.search(s):
        return done(m.group(1), True, m.group(1), True, "N3.r11_bare", s)

    # nothing matched: prose / platform name -> flag, do not guess
    leftover = s
    for pat in (_RE_UPTO, _RE_PRIOR, _RE_BEFORE, _RE_THROUGH, _RE_SINCE):
        leftover = pat.sub(" ", leftover)
    out["rule"] = "N3.r12_unparsed_prose" if _has_prose(leftover) else "N3.r13_unparsed"
    out["match_all"] = True
    out["confidence"] = "low"
    return out


_SEMANTIC = ("N3.r3", "N3.r4", "N3.r5", "N3.r6", "N3.r7", "N3.r8", "N3.r9")


def _is_semantic(rule: str) -> bool:
    return any(rule.startswith(p) for p in _SEMANTIC)


def norm_ranges(entries):
    """Normalize a versions.<affected|unaffected> list into structured ranges.

    A side whose rule is semantic (prior-to, >=a <b, through, <= ...) already
    encodes bound inclusivity, so it wins over the stored inclusive flags;
    only exact/bare values keep the flags coming from structured CPE data.
    """
    out = []
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        pkg, _ = norm_package(e.get("package"))
        raw_start, raw_end = e.get("version_start"), e.get("version_end")
        structured = bool(raw_start or raw_end)

        if not structured:
            raw = e.get("source_note") or e.get("criteria")
            p = parse_version(raw, e.get("platform"), pkg, match_all=True)
            if str(e.get("confidence") or "").lower() == "low":
                p["confidence"] = "low"
            p["status"] = e.get("status")
            p["cpe_product"] = e.get("cpe_product")
            out.append(p)
            continue

        start = parse_version(raw_start, e.get("platform"), pkg)
        end = parse_version(raw_end, e.get("platform"), pkg)
        # a semantic rule on either side carries both bounds -> take them
        primary = end if _is_semantic(end["rule"]) else (
            start if _is_semantic(start["rule"]) else None)
        if primary is not None:
            v_start, v_end = primary["version_start"], primary["version_end"]
            s_incl, e_incl = (primary["version_start_inclusive"] if v_start else False,
                              primary["version_end_inclusive"] if v_end else False)
            rule = primary["rule"]
            conf = primary["confidence"]
            unparsed = "unparsed" in rule
        else:
            v_start, v_end = start["version_start"], end["version_end"]
            s_incl = bool(e.get("version_start_inclusive", True)) if v_start else False
            e_incl = bool(e.get("version_end_inclusive", True)) if v_end else False
            rule, conf = f"start:{start['rule']}|end:{end['rule']}", "high"
            unparsed = "unparsed" in start["rule"] or "unparsed" in end["rule"]

        out.append({
            "raw": " ".join(x for x in (raw_start, raw_end) if x),
            "status": e.get("status"), "platform": e.get("platform"),
            "package": pkg, "cpe_product": e.get("cpe_product"),
            "version_start": v_start, "version_start_inclusive": s_incl,
            "version_end": v_end, "version_end_inclusive": e_incl,
            "match_all": unparsed and not v_start and not v_end,
            "rule": rule, "confidence": "low" if unparsed else conf,
        })
    return out


def norm_fixed(entries):
    out = []
    for f in entries or []:
        if not isinstance(f, dict):
            continue
        pkg, _ = norm_package(f.get("package"))
        p = parse_version(f.get("version"), f.get("platform"), pkg)
        out.append({"raw": f.get("version"), "version": p["version_start"],
                    "platform": f.get("platform"), "package": pkg,
                    "date": norm_date(f.get("date"))[0],
                    "rule": p["rule"],
                    "confidence": p["confidence"]})
    return out


# --------------------------------------------------------------------------- N6

# (canonical label, regex) - first match wins per label, order is stable
_VT_PATTERNS = [
    ("MITM", r"man[\s\-]?in[\s\-]?the[\s\-]?middle|\bmitm\b"),
    ("XSS", r"cross[\s\-]?site\s+scripting|\bxss\b"),
    ("CSRF", r"cross[\s\-]?site\s+request\s+forgery|\bcsrf\b"),
    ("SQL Injection", r"sql\s+injection|\bsqli\b"),
    ("OS Command Injection", r"command\s+injection|remote\s+command\s+execution|\brce\b"),
    ("Template Injection", r"template\s+injection|\bssti\b|expression\s+language\s+injection"),
    ("Code Injection", r"code\s+injection|inject(?:tion)?\s+of\s+(?:arbitrary\s+)?code"),
    ("Path Traversal", r"path\s+traversal|directory\s+traversal|zip\s+slip"),
    ("Directory Listing", r"directory\s+(?:listing|browsing)"),
    ("SSRF", r"server[\s\-]?side\s+request\s+forgery|\bssrf\b"),
    ("XXE", r"xml\s+external\s+entit|\bxxe\b"),
    ("Deserialization", r"deserialization|untrusted\s+data\s+deserializ"),
    ("Buffer Overflow", r"buffer\s+overflow|out[\s\-]?of[\s\-]?bounds\s+(?:write|read|access)|heap\s+overflow|stack\s+overflow"),
    ("Integer Overflow", r"integer\s+(?:overflow|wrap|underflow)|\boverflow\b"),
    ("Null Pointer Dereference", r"null\s+(?:pointer\s+)?dereferen|null\s+pointer\s+passing"),
    ("Use After Free", r"use[\s\-]?after[\s\-]?free"),
    ("Double Free", r"double\s+free"),
    ("Memory Corruption", r"memory\s+corruption|use[\s\-]?after[\s\-]?scope"),
    ("Heap Corruption", r"heap\s+(?:corruption|buffer)"),
    ("Out-of-bounds Read", r"out[\s\-]?of[\s\-]?bounds\s+read"),
    ("Information Disclosure", r"information\s+(?:disclosure|exposure|leak)|sensitive\s+data\s+expos|disclosure\s+of\s+information"),
    ("Authentication Bypass", r"authentication\s+bypass|bypass(?:ing)?\s+authentication|improper\s+authenticat"),
    ("Authorization Bypass", r"authorization\s+bypass|improper\s+access\s+control|broken\s+access\s+control|privilege\s+escalat"),
    ("Security Misconfiguration", r"misconfigur|insecure\s+default|improper\s+(?:privilege|restriction)s"),
    ("Open Redirect", r"open\s+redirect|url\s+redirect"),
    ("DoS", r"denial[\s\-]?of[\s\-]?service|\bdos\b|\bpanic\b.*remote|excessive\s+memory\s+consumption"),
    ("Cryptographic Issues", r"weak\s+(?:encryption|hash|random)|improper\s+(?:certificate|cryptograph)|insufficiently\s+random"),
    ("Certificate Issues", r"certificate\s+(?:validation|verification|pinning)"),
    ("Side Channel", r"side[\s\-]?channel|timing\s+attack|\bflush[\s\-]\+?\s*reload\b|spectre|meltdown"),
    ("Cache Poisoning", r"cache\s+poisoning|web\s+cache\s+splitting"),
    ("Request Smuggling", r"request\s+smuggling|desynchroniz"),
    ("Header Injection", r"header\s+injection|http\s+response\s+splitting"),
    ("Supply Chain", r"supply\s+chain|malicious\s+(?:package|dependency)"),
    ("Hardcoded Credentials", r"hard[\s\-]?coded\s+(?:credential|password|key)|exposed\s+credential"),
    ("Improper Input Validation", r"improper\s+input\s+validation|insufficient\s+validation"),
    ("Race Condition", r"race\s+condition|time[\s\-]?of[\s\-]?check"),
    ("Symbolic Link Following", r"link\s+following|symlink"),
    ("Resource Exhaustion", r"resource\s+exhaustion|uncontrolled\s+resource\s+consumption"),
    ("Unrestricted File Upload", r"unrestricted\s+upload|arbitrary\s+file\s+upload"),
    ("File Inclusion", r"file\s+inclusion|\blfi\b|\brfi\b"),
    ("LDAP Injection", r"ldap\s+injection"),
    ("SAML / SSO Issues", r"saml|single[\s\-]?sign[\s\-]?on\s+bypass"),
    ("Session Fixation", r"session\s+fixation"),
    ("Padding Oracle", r"padding\s+oracle|\bblen\b"),
    ("Clickjacking", r"clickjacking|ui\s+redress"),
    ("Improper Restriction of XML", r"improper\s+restriction\s+of\s+external\s+reference"),
]
_VT_COMPILED = [(label, re.compile(pat, re.I)) for label, pat in _VT_PATTERNS]
_VT_KEYS = {"CWE-79": "XSS", "CWE-89": "SQL Injection", "CWE-78": "OS Command Injection",
            "CWE-22": "Path Traversal", "CWE-918": "SSRF", "CWE-611": "XXE",
            "CWE-502": "Deserialization", "CWE-787": "Buffer Overflow",
            "CWE-416": "Use After Free", "CWE-476": "Null Pointer Dereference",
            "CWE-200": "Information Disclosure", "CWE-287": "Authentication Bypass",
            "CWE-284": "Authorization Bypass", "CWE-352": "CSRF",
            "CWE-327": "Cryptographic Issues", "CWE-400": "Resource Exhaustion",
            "CWE-601": "Open Redirect", "CWE-434": "Unrestricted File Upload"}


def norm_vuln_type(texts, cwe_ids=()):
    """Extract canonical vulnerability types from free text + CWE mapping."""
    found, rules = [], ["N6.r1_keyword", "N6.r2_cwe_map"]
    blob = " \n ".join(t for t in texts if isinstance(t, str) and t)
    for label, rx in _VT_COMPILED:
        if label not in found and rx.search(blob):
            found.append(label)
    for c in cwe_ids or []:
        label = _VT_KEYS.get(c if isinstance(c, str) else "")
        if label and label not in found:
            found.append(label)
    return found, rules


# ------------------------------------------------------------------ aggregation


def normalize_record(rec: dict) -> dict:
    """Return the `normalized` block for a record. Input is not modified."""
    v = rec.get("vulnerability") or {}
    ver = rec.get("versions") or {}
    exp = rec.get("exploitation") or {}
    src = rec.get("source") or {}
    rem = rec.get("remediation") or {}

    pub, pub_rule = norm_date(v.get("published_at") or src.get("published_at"))
    upd, _ = norm_date(v.get("updated_at") or src.get("updated_at"))
    rel, _ = norm_date(src.get("retrieved_at"))

    cwe, cwe_rule = norm_cwe(v.get("cwe"))
    vtypes, vt_rules = norm_vuln_type(
        [v.get("title"), v.get("description"), v.get("summary")]
        + [t.get("description") if isinstance(t, dict) else t
           for t in ((rec.get("metadata", {}).get("raw_data") or {})
                     .get("problemTypes") or [{}])[0].get("descriptions", [])
           if isinstance(t, dict)]
        + list(v.get("vulnerability_type") or []),
        cwe)

    kev, kev_rule = norm_bool(exp.get("cisa_kev"))
    ke, _ = norm_bool(exp.get("known_exploited"))
    ea, _ = norm_bool(exp.get("exploit_available"))
    ev, _ = norm_bool(exp.get("exploit_verified"))
    rw, rw_rule = norm_bool(exp.get("ransomware_use"))

    affected = norm_ranges(ver.get("affected"))
    unaffected = norm_ranges(ver.get("unaffected"))

    pkg_names, rules = [], ["N2.r1_strip_na"]
    for n in (ver.get("package_names") or []):
        p, _r = norm_package(n)
        if p and p not in pkg_names:
            pkg_names.append(p)

    return {
        "schema": "norm_v1",
        "dates": {"published_at": pub, "updated_at": upd, "retrieved_at": rel,
                  "rule": pub_rule},
        "vulnerability": {
            "cwe": cwe, "cwe_rule": cwe_rule,
            "vulnerability_type": vtypes, "vulnerability_type_rules": vt_rules,
            "package": norm_package(v.get("component"))[0],
        },
        "versions": {"affected": affected, "unaffected": unaffected,
                     "fixed": norm_fixed(ver.get("fixed")),
                     "package_names": pkg_names,
                     "rules": ["N3.r1-r13", "N2.r1"]},
        "exploitation": {"known_exploited": ke, "cisa_kev": kev,
                         "exploit_available": ea, "exploit_verified": ev,
                         "ransomware_use": rw,
                         "kev_date_added": norm_date(exp.get("kev_date_added"))[0],
                         "kev_due_date": norm_date(exp.get("kev_due_date"))[0],
                         "rule": rw_rule},
        "remediation": {"release_dates": [norm_date(d)[0]
                                          for d in (rem.get("release_dates") or [])],
                        "rule": "N1.r1_iso"},
    }
