"""Evidence state machine (no LLM): preconditions, ruled_out, changes, contradictions.

Pure functions over plain dicts so they are unit-testable and used by both
the Agent and the no-LLM baseline.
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

    def as_dict(self) -> dict:
        return {"id": self.id, "text": self.text, "status": self.status,
                "evidence": list(self.evidence)}


@dataclass
class Finding:
    cve: str
    why: str = ""
    applicability_label: str = "unknown"   # high | medium | low | unknown
    applicability: float = 0.3
    risk: float = 5.0
    impact: str = ""
    preconditions: list[Precondition] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    rank: int = 0

    def as_dict(self) -> dict:
        return {"rank": self.rank, "cve": self.cve,
                "applicability_label": self.applicability_label,
                "applicability": round(self.applicability, 2),
                "risk": round(self.risk, 1), "impact": self.impact,
                "why": self.why,
                "preconditions": [p.as_dict() for p in self.preconditions],
                "checks": self.checks, "sources": self.sources}


@dataclass
class State:
    """All CVEs currently tracked, active or ruled out."""
    active: dict[str, Finding] = field(default_factory=dict)
    ruled_out: dict[str, dict] = field(default_factory=dict)   # cve -> {reason, reason_key, evidence}
    contradictions: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def all_ids(self) -> list[str]:
        return list(self.active) + list(self.ruled_out)

    def apply_updates(self, updates: list[dict]) -> list[str]:
        """updates: [{cve, precondition_id | precondition_text, status, evidence}]
        Returns CVEs newly ruled out. Refuted wins over satisfied (safety)."""
        newly: list[str] = []
        for u in updates:
            f = self.active.get(u.get("cve", ""))
            if not f:
                continue
            pid = u.get("precondition_id")
            ptext = (u.get("precondition_text") or "").lower()
            for p in f.preconditions:
                if (pid and p.id == pid) or (ptext and ptext in p.text.lower()):
                    new = u.get("status", "unknown")
                    if new not in STATUSES:
                        continue
                    if p.status == "refuted" and new == "satisfied":
                        self._contradiction(u["cve"], p, "refuted->satisfied", u)
                        continue
                    if p.status != new:
                        p.status = new
                    ev = u.get("evidence") or []
                    for e in ev:
                        if e not in p.evidence:
                            p.evidence.append(e)
        # after updates: required refuted -> rule out
        for cve, f in list(self.active.items()):
            ref = next((p for p in f.preconditions
                        if p.required and p.status == "refuted"), None)
            if ref:
                self.ruled_out[cve] = {
                    "cve": cve,
                    "reason": f"precondition refuted: {ref.text}"
                              + (f" ({'; '.join(ref.evidence)})" if ref.evidence else ""),
                    "reason_key": "precondition_refuted",
                    "evidence": ref.evidence}
                del self.active[cve]
                newly.append(cve)
        return newly

    def rule_out(self, cve: str, reason: str, reason_key: str = "other",
                 evidence: list[str] | None = None):
        self.active.pop(cve, None)
        self.ruled_out[cve] = {"cve": cve, "reason": reason,
                               "reason_key": reason_key,
                               "evidence": evidence or []}

    def _contradiction(self, cve: str, p: Precondition, kind: str, u: dict):
        self.contradictions.append({
            "about": f"{cve}: {p.text}",
            "between": ["previous evidence", "new observation"],
            "explanation": f"observation says {u.get('status')} but precondition was "
                           f"already {p.status}; keeping {p.status} (refuted is final). "
                           f"observation={str(u.get('raw', u))[:150]}"})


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
