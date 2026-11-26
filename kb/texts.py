"""Build the two retrieval texts (Dense / Sparse) from one record + its
normalized block.  These are DERIVED views; the JSON record stays the source of
truth and is never modified.

Dense text  -> semantic prose for BAAI/bge-small-en-v1.5 (512 token model).
Sparse text -> identifier / token rich string for lexical retrieval.

Design rules (from the ingestion spec):
- empty/missing fields never appear as the words "None"/"null"/"";
- no needless duplication (title that only repeats the description is dropped);
- Dense text keeps a priority order and, if over the token budget, drops whole
  low-priority LINES (never slices mid-word / mid-identifier);
- version strings are taken from the NORMALIZED values (prose already parsed),
  falling back to raw only when unparsed.
"""
from __future__ import annotations

import re

_DENSE_BUDGET = 1700       # ~425 tokens, safely under the model's 512-token limit
_WS = re.compile(r"\s+")


def _clean(s) -> str:
    return _WS.sub(" ", str(s)).strip() if s is not None else ""


def _range_str(r: dict) -> str:
    """Human/lexical rendering of one normalized range (no prose junk)."""
    parts = []
    if r.get("version_start"):
        parts.append((">=" if r.get("version_start_inclusive") else ">") + str(r["version_start"]))
    if r.get("version_end"):
        parts.append(("<=" if r.get("version_end_inclusive") else "<") + str(r["version_end"]))
    if not parts:
        return ""
    where = r.get("platform") or r.get("package")
    s = " ".join(parts)
    return f"{s} ({where})" if where else s


# ----------------------------------------------------------------- dense text


def build_dense_text(rec: dict, norm: dict) -> str:
    """Priority-ordered, deduped semantic text; truncated by dropping lines."""
    v = rec.get("vulnerability") or {}
    sev = rec.get("severity") or {}
    atk = rec.get("attack") or {}
    imp = rec.get("impact") or {}
    rem = rec.get("remediation") or {}
    exp = rec.get("exploitation") or {}
    nv = (norm or {}).get("versions") or {}
    nvt = (norm or {}).get("vulnerability") or {}

    ident = " ".join(x for x in (_clean(v.get("vendor")), _clean(v.get("product")),
                                 _clean(v.get("component"))) if x)
    desc = _clean(v.get("description"))
    summary = _clean(v.get("summary"))
    title = _clean(v.get("title"))
    # a title that merely repeats the (truncated) description adds nothing
    if title and (not desc or desc.lower().startswith(title.lower()[:40])
                  or title.lower().rstrip(".") in desc.lower()):
        title = ""

    header = " | ".join(x for x in (rec.get("cve_id", ""), ident) if x)
    must = [header]
    if desc:
        must.append(desc)
    optional = []
    if summary and summary.lower()[:40] != desc.lower()[:40]:
        optional.append(summary)
    if title:
        optional.append(title)

    vt = ", ".join(nvt.get("vulnerability_type") or [])
    if vt:
        optional.append(f"Vulnerability type: {vt}")
    cwe = ", ".join(nvt.get("cwe") or [])
    if cwe:
        optional.append(f"Weakness: {cwe}")

    cv = (sev.get("cvss") or [{}])[0]
    sev_bits = [x for x in (_clean(sev.get("severity")),
                            (f"CVSS {cv.get('score')}" if cv.get("score") is not None else ""),
                            (f"({cv.get('version')})" if cv.get("version") else "")) if x]
    if sev_bits:
        optional.append("Severity: " + " ".join(sev_bits))
    if cv.get("vector"):
        optional.append(f"CVSS vector: {cv['vector']}")

    atk_bits = [f"{k.replace('_',' ')}: {atk[k]}" for k in
                ("vector", "complexity", "privileges_required", "user_interaction", "scope")
                if atk.get(k)]
    if atk_bits:
        optional.append("Attack: " + ", ".join(atk_bits))
    for k, label in (("scenario", "Scenario"), ("prerequisites", "Prerequisites"),
                     ("technical_details", "Technical details")):
        if _clean(atk.get(k)):
            optional.append(f"{label}: {_clean(atk[k])}")

    imp_bits = [f"{k} impact: {imp[k]}" for k in ("confidentiality", "integrity", "availability")
                if _clean(imp.get(k))]
    if _clean(imp.get("description")):
        imp_bits.append(_clean(imp["description"]))
    if imp_bits:
        optional.append("Impact: " + "; ".join(imp_bits))

    affected = [s for r in nv.get("affected", []) if (s := _range_str(r))]
    if affected:
        optional.append("Affected versions: " + "; ".join(dict.fromkeys(affected))[:400])
    fixed = [f"{x.get('package') or ''} {x.get('version') or ''}".strip()
             for x in nv.get("fixed", []) if x.get("version")]
    if not fixed:
        fixed = [f"{r.get('package') or ''} {r.get('version') or ''}".strip()
                 for r in (rec.get("versions") or {}).get("fixed", []) if r.get("version")]
    fixed = [x for x in dict.fromkeys(fixed) if x]
    if fixed:
        optional.append("Fixed in: " + "; ".join(fixed)[:300])

    for k, label in (("mitigations", "Mitigations"), ("workarounds", "Workarounds")):
        vals = [x for x in (rem.get(k) or []) if _clean(x)]
        if vals:
            optional.append(f"{label}: " + "; ".join(_clean(x) for x in vals)[:300])
    if _clean(rem.get("patch_description")):
        optional.append("Patch: " + _clean(rem["patch_description"]))

    exp_bits = []
    if exp.get("known_exploited"):
        exp_bits.append("known exploited in the wild (CISA KEV)")
    if exp.get("ransomware_use") and str(exp["ransomware_use"]).lower() != "unknown":
        exp_bits.append(f"ransomware use: {exp['ransomware_use']}")
    if exp.get("exploit_available"):
        exp_bits.append("public exploit available")
    if exp_bits:
        optional.append("Exploitation: " + "; ".join(exp_bits))

    text = "\n".join(x for x in must if x)
    for line in optional:                     # add lines until the budget is hit
        if len(text) + len(line) + 1 > _DENSE_BUDGET:
            break
        text += "\n" + line
    return text[:_DENSE_BUDGET].rstrip()


# ---------------------------------------------------------------- sparse text


def build_sparse_text(rec: dict, norm: dict) -> str:
    """Token-dense lexical string: identifiers, versions, aliases, CWE, tags."""
    v = rec.get("vulnerability") or {}
    sev = rec.get("severity") or {}
    src = rec.get("source") or {}
    ver = rec.get("versions") or {}
    rem = rec.get("remediation") or {}
    exp = rec.get("exploitation") or {}
    nv = (norm or {}).get("versions") or {}
    nvt = (norm or {}).get("vulnerability") or {}

    toks: list[str] = []

    def add(x):
        if x:
            toks.append(str(x))

    add(rec.get("cve_id"))
    for e in rec.get("external_ids") or []:
        add(e)
    for c in rec.get("related_cves") or []:
        add(c)

    for k in ("vendor", "product", "product_family", "component"):
        add(_clean(v.get(k)))

    # versions: normalized structured bounds (no prose, no "n/a:" prefixes)
    for r in nv.get("affected", []) + nv.get("unaffected", []):
        for key in ("version_start", "version_end"):
            add(r.get(key))
        add(r.get("platform"))
        add(r.get("package"))
        add(r.get("cpe_product"))
    for pkg in (nv.get("package_names") or ver.get("package_names") or []):
        add(pkg)

    for f in nv.get("fixed", []):
        add(f.get("version"))
        add(f.get("package"))
    for f in ver.get("fixed", []):
        add(f.get("version"))
    for rv in rem.get("release_versions") or []:
        add(rv)

    for c in nvt.get("cwe") or v.get("cwe") or []:
        add(c)
        add(str(c).replace("CWE-", "").replace("cwe-", ""))
    for t in nvt.get("vulnerability_type") or []:
        add(t)
        for w in re.findall(r"[A-Za-z0-9]+", str(t)):
            add(w)

    add(_clean(sev.get("severity")))
    for cv in sev.get("cvss") or []:
        add(cv.get("version"))
        add(cv.get("score"))
        if cv.get("vector"):
            add(cv["vector"])
            add(cv["vector"].replace("/", " ").replace(":", " "))

    for k in ("vector", "complexity", "privileges_required", "user_interaction"):
        add((rec.get("attack") or {}).get(k))

    for url in rem.get("commits") or []:
        for h in re.findall(r"[0-9a-f]{7,40}", str(url)):
            add(h)

    for s in ("cisa_kev", "known_exploited"):
        if exp.get(s):
            add(s)

    add(src.get("name"))
    add(src.get("type"))
    for t in rec.get("tags") or []:
        add(t)

    # collapse repeats but keep first-seen order (BM25 still counts tf)
    seen, out = set(), []
    for t in toks:
        t = t.strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return " ".join(out)
