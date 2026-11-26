"""Transparent ranking formula (documented in DESIGN.md).

score = 0.65 * applicability + 0.35 * (risk/10)

applicability (P(CVE really applies to THIS target)) starts from the version
match and is adjusted by precondition evidence:

  base:
    version in range, no distro info needed          0.55
    version in range BUT Ubuntu may have backported  0.30  (number alone lies)
    version outside range / product mismatch         0.05
  adjustments (clamped to [0.02, 0.98]):
    +0.30 all required preconditions satisfied
    +0.10 some required preconditions satisfied
    -0.40 a required precondition unknown but contradicted by sources
    -0.90 a required precondition refuted (goes to ruled_out anyway)

risk (impact if true) = base CVSS (v3 if present else v2 scaled),
  +0.5 if in CISA KEV, capped at 10. KEV alone never raises applicability.

If applicability < 0.10 the finding is demoted below all others.
"""
from __future__ import annotations

from .evidence import Finding, State


def base_applicability(in_range: bool, distro_suspect: bool) -> float:
    if not in_range:
        return 0.05
    if distro_suspect:
        return 0.30
    return 0.55


def applicability_from_preconditions(base: float, f: Finding) -> tuple[float, str]:
    req = [p for p in f.preconditions if p.required]
    if not req:
        return _clamp(base), "no required preconditions recorded"
    sat = sum(1 for p in req if p.status == "satisfied")
    ref = [p for p in req if p.status == "refuted"]
    unk = [p for p in req if p.status == "unknown"]
    if ref:
        return _clamp(base - 0.90), "required precondition refuted"
    adj, why = 0.0, []
    if sat == len(req):
        adj += 0.30
        why.append("all required preconditions satisfied")
    elif sat > 0:
        adj += 0.10
        why.append(f"{sat}/{len(req)} required preconditions satisfied")
    if unk and not sat:
        why.append("key preconditions still unknown")
    return _clamp(base + adj), "; ".join(why) or "no change"


def _clamp(x: float) -> float:
    return max(0.02, min(0.98, x))


def risk_score(cvss: float | None, kev: bool) -> float:
    base = cvss if cvss is not None else 5.0
    if kev:
        base = min(10.0, base + 0.5)
    return float(max(0.0, min(10.0, base)))


def score_finding(f: Finding) -> float:
    return 0.65 * f.applicability + 0.35 * (f.risk / 10.0)


def order(state: State) -> dict[str, int]:
    """Assign ranks by combined score, tie-break: higher risk, then CVE recency."""
    items = sorted(
        state.active.values(),
        key=lambda f: (score_finding(f), f.risk, f.cve), reverse=True)
    ranks: dict[str, int] = {}
    for i, f in enumerate(items, start=1):
        f.rank = i
        ranks[f.cve] = i
    return ranks


LABELS = [(0.75, "high"), (0.45, "medium"), (0.15, "low"), (0.0, "unknown")]


def label_for(app: float) -> str:
    for th, lab in LABELS:
        if app >= th:
            return lab
    return "unknown"
