"""Evidence state machine (no LLM): preconditions, claims, ruled_out, changes.

Pure data structures + deterministic transition rules:

- each precondition records CLAIMS (evidence_id -> satisfied|refuted); the
  effective status is derived, and a satisfied-claim vs refuted-claim conflict
  keeps the precondition `unknown` and emits a contradiction entry (never
  silently picks a winner);
- refuted beats satisfied when the tool layer says the conflict is resolved
  (`resolve=True`, e.g. a service restart re-read) or two independent
  observations refute the same precondition;
- a required precondition ending `refuted` moves the CVE to ruled_out with a
  reason_key chosen by the tool layer (distro_fixed / vendor_patch_applied /
  precondition_refuted).
"""
from __future__ import annotations

from dataclasses import dataclass, field

STATUSES = ("satisfied", "refuted", "unknown", "not_applicable")


@dataclass
class Precondition:
    id: str
    text: str
    status: str = "unknown"           # satisfied | refuted | unknown | not_applicable
    required: bool = True             # if refuted -> CVE must be ruled out
    evidence: list[str] = field(default_factory=list)
    key: str = ""                     # version|module|config|endpoint|access|...
    claims: dict[str, str] = field(default_factory=dict)  # evidence_id -> status
    token: str = ""                   # rule token (require_all_denied, cli...)
    cap: float | None = None          # applicability cap while unknown
    plugin: bool = False              # vendor patch-plugin semantics

    def as_dict(self) -> dict:
        d = {"id": self.id, "text": self.text, "status": self.status,
             "evidence": list(self.evidence)}
        if self.key:
            d["key"] = self.key
        return d


@dataclass
class Finding:
    cve: str
    why: str = ""
    applicability_label: str = "unknown"   # high | medium | low | unknown
    applicability: float = 0.3
    risk: float = 5.0
    kev: bool = False
    risk_adj: float = 0.0             # cumulative risk effect from observations
    impact: str = ""
    preconditions: list[Precondition] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    rank: int = 0
    # audited LLM override (relabel_finding tool): applied after the formula,
    # never silently - the note + evidence ids stay in state
    label_override: str = ""
    applicability_override: float | None = None

    def as_dict(self) -> dict:
        return {"rank": self.rank, "cve": self.cve,
                "applicability_label": self.applicability_label,
                "applicability": round(self.applicability, 2),
                "risk": round(self.risk, 1), "impact": self.impact,
                "kev": self.kev,
                "why": self.why,
                "preconditions": [p.as_dict() for p in self.preconditions],
                "checks": self.checks, "sources": self.sources}


@dataclass
class State:
    """All CVEs currently tracked, active or ruled out."""
    active: dict[str, Finding] = field(default_factory=dict)
    ruled_out: dict[str, dict] = field(default_factory=dict)
    contradictions: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    evidence_texts: dict[str, str] = field(default_factory=dict)

    def all_ids(self) -> list[str]:
        return list(self.active) + list(self.ruled_out)

    def add_evidence_text(self, eid: str, text: str) -> None:
        if eid and text:
            self.evidence_texts.setdefault(str(eid), str(text))

    # ------------------------------------------------------------------ rules
    def apply_updates(self, updates: list[dict]) -> list[str]:
        """updates: [{cve, precondition_id | precondition_text, status,
        evidence, resolve?, reason_key?, risk_delta?}].
        Returns CVEs newly ruled out. Deterministic contradiction handling."""
        newly: list[str] = []
        touched: list[tuple[Finding, Precondition]] = []
        for u in updates:
            f = self.active.get(str(u.get("cve", "")).strip().upper())
            if not f:
                continue
            pid = u.get("precondition_id")
            ptext = (u.get("precondition_text") or "").lower()
            new = u.get("status", "unknown")
            if new not in STATUSES:
                continue
            ev = [str(e) for e in (u.get("evidence") or [])]
            for p in f.preconditions:
                if (pid and p.id == pid) or (ptext and ptext in p.text.lower()):
                    if p.status == "refuted":
                        continue                     # refuted is final
                    if new in ("satisfied", "refuted"):
                        for e in ev or [f"claim{len(p.claims) + 1}"]:
                            p.claims.setdefault(e, new)
                    if p.status != new:
                        p.status = new
                    for e in ev:
                        if e not in p.evidence:
                            p.evidence.append(e)
                    touched.append((f, p))
        for f, p in touched:                    # claims -> effective statuses
            self._settle(f, p, updates)
        for u in updates:                       # observation risk effects
            d = u.get("risk_delta")
            f = self.active.get(str(u.get("cve", "")).strip().upper())
            if f and isinstance(d, (int, float)) and d:
                f.risk_adj = max(-4.0, min(4.0, f.risk_adj + float(d)))
        for cve, f in list(self.active.items()):    # required refuted -> out
            ref = next((p for p in f.preconditions
                        if p.required and p.status == "refuted"), None)
            if ref:
                u = next((u for u in updates
                          if str(u.get("cve", "")).upper() == cve), {})
                key = u.get("reason_key") or (
                    "vendor_patch_applied" if ref.plugin
                    else "precondition_refuted")
                why = f"precondition refuted: {ref.text}"
                if ref.evidence:
                    why += f" ({'; '.join(ref.evidence)})"
                self.ruled_out[cve] = {"cve": cve, "reason": why,
                                       "reason_key": key,
                                       "evidence": list(ref.evidence)}
                del self.active[cve]
                newly.append(cve)
        return newly

    def _settle(self, f: Finding, p: Precondition, updates: list[dict]):
        """Effective status from claims; refuted wins, unresolved conflict
        stays unknown with a contradiction entry. A default_on ASSUMPTION
        (profile:default) is not evidence and yields to a real refutation."""
        sat = sorted(e for e, s in p.claims.items() if s == "satisfied")
        ref = sorted(e for e, s in p.claims.items() if s == "refuted")
        real_sat = [e for e in sat if e != "profile:default"]
        if ref and sat and not real_sat:
            p.status = "refuted"        # stock-deployment assumption overridden
            return
        if ref and sat:
            u = next((u for u in updates
                      if str(u.get("cve", "")).upper() == f.cve), {})
            resolve = bool(u.get("resolve")) or len(ref) >= 2
            label = _topic(p)
            if resolve:
                p.status = "refuted"              # decisive later evidence
                if not any(c["about"] == f.cve for c in self.contradictions):
                    self._contradiction(f.cve, sat + ref,
                                        "observations initially conflicted about "
                                        f"{label}; the later evidence "
                                        f"({', '.join(ref)}) settles it and the "
                                        "vulnerable state is considered resolved.")
            else:
                p.status = "unknown"
                if not any(c["about"] == f.cve
                           and set(c["between"]) == set(sat + ref)
                           for c in self.contradictions):
                    self._contradiction(f.cve, sat + ref,
                                        f"profile evidence ({', '.join(sat)}) "
                                        f"and the new observation "
                                        f"({', '.join(ref)}) disagree about "
                                        f"{label}. Keeping it unknown and "
                                        "proposing the check that settles it"
                                        " (e.g. restart the service and re-read"
                                        " the banner) instead of trusting one.")
        elif ref:
            p.status = "refuted"
        elif sat:
            p.status = "satisfied"

    def _contradiction(self, about: str, between: list[str],
                       explanation: str):
        self.contradictions.append({"about": about,
                                    "between": list(between),
                                    "explanation": explanation})

    def rule_out(self, cve: str, reason: str, reason_key: str = "other",
                 evidence: list[str] | None = None):
        self.active.pop(cve, None)
        self.ruled_out[cve] = {"cve": cve, "reason": reason,
                               "reason_key": reason_key,
                               "evidence": list(evidence or [])}


def _topic(p: Precondition) -> str:
    low = p.text.lower()
    if "version" in low or "package" in low:
        return p.key or "the effective version/package"
    return p.key or p.text[:60]


def diff_ranks(prev: dict[str, int], curr: dict[str, int],
               reasons: dict[str, str] | None = None) -> list[dict]:
    """changes[] between two rank maps; includes enters/exits."""
    out = []
    for cve, to in curr.items():
        frm = prev.get(cve)
        if frm != to:
            out.append({"cve": cve, "from_rank": frm, "to_rank": to,
                        "reason": (reasons or {}).get(cve, "new observation")})
    for cve in prev:
        if cve not in curr:
            out.append({"cve": cve, "from_rank": prev[cve], "to_rank": None,
                        "reason": (reasons or {}).get(cve, "moved out of active list")})
    return out
