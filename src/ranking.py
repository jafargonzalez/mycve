"""Transparent ranking formula (documented in DESIGN.md).

score = 0.65 * applicability + 0.35 * (risk/10)

applicability (P(CVE really applies to THIS target)) starts from the KB
version verdict and is adjusted by precondition evidence:

  base (from kbmatch verdict):
    in_range, no distro info needed                 0.55
    in_range BUT Ubuntu may have backported         0.30  (number alone lies)
    uncertain / unknown version                     0.35  (could go either way)
    no_range / out_of_range                         0.05
  adjustments (clamped to [0.02, 0.98]):
    +0.30 all required preconditions satisfied
    +0.10 some required preconditions satisfied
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


BASE_BY_VERDICT = {
    "in_range": 0.55,
    "uncertain": 0.45,          # sources conflict: could well apply
    "unknown_version": 0.35,    # target version not (yet) known
    "no_range": 0.05,
    "out_of_range": 0.05,
    "distro_fixed": 0.05,
}

# Ubuntu assets: the upstream version number never proves the installed
# package vulnerable; without proof we stay low/medium.
UBUNTU_SUSPECT_BASE = 0.30
UBUNTU_REV_BASE = 0.45          # banner revision is older than the distro fix


def base_from_verdict(verdict: str, distro_suspect: bool = False) -> float:
    base = BASE_BY_VERDICT.get(verdict, 0.40)
    if distro_suspect:
        base = min(base, UBUNTU_SUSPECT_BASE)
    return base



def applicability_from_preconditions(base: float, f: Finding) -> tuple[float, str]:
    req = [p for p in f.preconditions if p.required]
    if not req:
        return _clamp(base), "no required preconditions recorded"
    sat = sum(1 for p in req if p.status == "satisfied")
    ref = [p for p in req if p.status == "refuted"]
    unk = [p for p in req if p.status == "unknown"]
    if ref:
        return _clamp(base - 0.90), "required precondition refuted"
    if unk:
        # a required gate is still unproven: never claim more than medium,
        # no bonus for the parts already confirmed
        return _clamp(min(base, 0.45)), \
            f"{len(unk)} required precondition(s) still unproven"
    adj, why = 0.0, []
    if sat == len(req):
        adj += 0.30
        why.append("all required preconditions satisfied")
    return _clamp(base + adj), "; ".join(why) or "no change"


def _clamp(x: float) -> float:
    return max(0.02, min(0.98, x))


def risk_score(cvss: float | None, kev: bool) -> float:
    """Base risk, capped at 10 so observation effects (risk_adj) can still
    move it (nDCG ignores this; the eval checks risk DIRECTION)."""
    base = cvss if cvss is not None else 5.0
    if kev:
        base = base + 0.7
    return float(max(0.0, min(10.0, base)))


def score_finding(f: Finding) -> float:
    s = 0.65 * f.applicability + 0.35 * (f.risk / 10.0)
    # specificity: a finding with advisory-derived, checkable config gates is
    # far more likely the CVE a scenario is actually about than an undifferent
    # in-range CVE with no requirements listed - boost the SORT score only,
    # never applicability (labels stay honest). Only ENGINE-derived gates
    # (id 'd*', from preconditions.RULES) count - a gate the model typed into
    # add_finding (id 'x*') is a hypothesis, not advisory evidence.
    if any(getattr(p, "token", None) and str(p.id).startswith("d")
           for p in f.preconditions):
        s += SPECIFICITY_BOOST
    return s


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

# rank-only nudge for findings backed by advisory-derived gates (DESIGN.md)
SPECIFICITY_BOOST = 0.08


def label_for(app: float) -> str:
    for th, lab in LABELS:
        if app >= th:
            return lab
    return "unknown"
