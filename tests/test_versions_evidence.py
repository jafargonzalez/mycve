"""Unit tests for the two silent-failure hot spots named in the challenge
(challenge section 11, item 8):

1. src.versions  - dpkg + generic version comparison and range matching.
   A wrong comparator silently misclassifies whole CVE lists (e.g. reading
   0.10 < 0.6 as strings, or missing a Debian backport revision).
2. src.evidence  - precondition claim -> effective status -> ruled_out /
   contradictions. A bug here silently deletes or resurrects findings.

Run:  .\.venv\Scripts\python.exe -m pytest tests -q
"""
from __future__ import annotations

import pytest

from src.evidence import Finding, Precondition, State, diff_ranks
from src.versions import (Range, dpkg_ge, dpkg_le, dpkg_lt, dpkg_vercmp,
                          parse_version_string, ver_lt, vercmp)


# ------------------------------------------------------------------ dpkg vercmp
class TestDpkgVercmp:
    def test_numeric_revision_not_lexicographic(self):
        # the classic trap: string compare says 0.6 > 0.10
        assert dpkg_lt("1:8.9p1-3ubuntu0.6", "1:8.9p1-3ubuntu0.10")

    def test_epoch_dominates(self):
        assert dpkg_lt("8.9p1-1", "1:8.9p1-1")
        assert dpkg_ge("1:8.9p1-1", "2:8.9p1-1") is False

    def test_backport_keeps_upstream_version(self):
        # upstream identical, debian revision decides (Ubuntu backport case)
        assert dpkg_lt("1.18.0-6ubuntu14", "1.18.0-6ubuntu14.4")

    def test_tilde_sorts_before_empty(self):
        assert dpkg_lt("1.0~rc1", "1.0")

    def test_equal_versions(self):
        assert dpkg_vercmp("2.4.49-1", "2.4.49-1") == 0

    def test_letter_vs_digit_segment(self):
        assert dpkg_lt("8.9p1-1", "8.9p1-2")
        assert dpkg_le("8.9p1", "8.9p1-0")


# ---------------------------------------------------------------- generic vercmp
class TestGenericVercmp:
    def test_dotted_numeric(self):
        assert ver_lt("2.4.49", "2.4.50")
        assert vercmp("2.4.49", "2.4.49") == 0

    def test_component_width_differs(self):
        # 1.18 vs 1.2 must compare numerically per component, not as text
        assert ver_lt("1.2.0", "1.18.0")

    def test_trailing_suffix(self):
        assert ver_lt("8.9p1", "9.0p1")
        assert ver_lt("13.1-48.47", "13.1-49")

    def test_long_vs_short_same_prefix(self):
        assert ver_lt("7.10", "7.10.2")

    def test_year_major(self):
        assert ver_lt("2023.11.3", "2024.03.1")


# ------------------------------------------------------------------------ ranges
class TestRange:
    def test_exact(self):
        r = Range(start="2.4.49", end="2.4.49")
        assert r.contains("2.4.49")
        assert not r.contains("2.4.48")
        assert not r.contains("2.4.50")

    def test_exclusive_end(self):
        r = Range(start="7.4.17", start_incl=True, end="7.13.0", end_incl=False)
        assert r.contains("7.12.5")
        assert not r.contains("7.13.0")
        assert r.contains("7.4.17")

    def test_dpkg_range_backport(self):
        r = Range(end="1:8.9p1-3ubuntu0.10", end_incl=False, use_dpkg=True)
        assert r.contains("1:8.9p1-3ubuntu0.6")     # vulnerable
        assert not r.contains("1:8.9p1-3ubuntu0.10")  # patched by Ubuntu

    def test_empty_range_matches_all(self):
        assert Range().contains("1.0")

    def test_missing_version_never_matches(self):
        assert not Range(start="1.0").contains("")

    def test_equals(self):
        assert Range(equals="1.18.0").contains("1.18.0")
        assert not Range(equals="1.18.0").contains("1.18.1")


class TestParseVersionString:
    def test_banner_with_distro_suffix(self):
        assert parse_version_string("8.9p1 Ubuntu-3ubuntu0.6") == ("8.9p1", "3ubuntu0.6")

    def test_dpkg_full(self):
        assert parse_version_string("1:8.9p1-3ubuntu0.10") == ("1:8.9p1", "3ubuntu0.10")

    def test_plain_version(self):
        assert parse_version_string("2.4.49") == ("2.4.49", "")


# ---------------------------------------------------- evidence state machine
def _finding(cve="CVE-2024-6387", pcs=None):
    f = Finding(cve=cve, why="test")
    for pc in (pcs or []):
        f.preconditions.append(pc)
    return f


def _state_with(f: Finding) -> State:
    s = State()
    s.active[f.cve] = f
    return s


class TestPreconditionUpdates:
    def test_satisfied_then_decisively_refuted_rules_out(self):
        p = Precondition(id="p1", text="package < 1:8.9p1-3ubuntu0.10", required=True)
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "satisfied", "evidence": ["o1"]}])
        assert s.active["CVE-2024-6387"].preconditions[0].status == "satisfied"
        # flipping a previously-satisfied REQUIRED gate needs decisive evidence
        # (resolve=True); a bare claim flip stays unknown with a contradiction
        # (see TestContradictions).
        out = s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                                "status": "refuted", "evidence": ["o2"],
                                "resolve": True,
                                "reason_key": "distro_fixed"}])
        assert out == ["CVE-2024-6387"]
        assert "CVE-2024-6387" not in s.active
        assert s.ruled_out["CVE-2024-6387"]["reason_key"] == "distro_fixed"
        assert "o2" in s.ruled_out["CVE-2024-6387"]["evidence"]

    def test_optional_refutation_does_not_rule_out(self):
        p = Precondition(id="p1", text="cgi module loaded", required=False)
        s = _state_with(_finding(pcs=[p]))
        out = s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                                "status": "refuted", "evidence": ["o1"]}])
        assert out == []
        assert "CVE-2024-6387" in s.active

    def test_refuted_is_final(self):
        p = Precondition(id="p1", text="required gate", required=True)
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "refuted", "evidence": ["o1"]}])
        # the CVE is already out; a later satisfied claim cannot resurrect it
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "satisfied", "evidence": ["o2"]}])
        assert "CVE-2024-6387" not in s.active
        assert "CVE-2024-6387" in s.ruled_out

    def test_unknown_status_value_is_ignored(self):
        p = Precondition(id="p1", text="gate")
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "probably-true", "evidence": ["o1"]}])
        assert s.active["CVE-2024-6387"].preconditions[0].status == "unknown"
        assert s.ruled_out == {}

    def test_update_for_unknown_cve_is_noop(self):
        s = _state_with(_finding(pcs=[Precondition(id="p1", text="g")]))
        s.apply_updates([{"cve": "CVE-0000-0000", "precondition_id": "p1",
                          "status": "refuted"}])
        assert len(s.active) == 1 and s.ruled_out == {}

    def test_match_by_precondition_text(self):
        p = Precondition(id="p1", text="CGI module is enabled")
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387",
                          "precondition_text": "cgi module",
                          "status": "satisfied", "evidence": ["o9"]}])
        assert s.active["CVE-2024-6387"].preconditions[0].status == "satisfied"


class TestContradictions:
    def test_conflicting_claims_stay_unknown_with_contradiction(self):
        p = Precondition(id="p1", text="banner version", required=True)
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "satisfied", "evidence": ["profile"]}])
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "refuted", "evidence": ["o1"]}])
        # one-vs-one conflict: NOT silently resolved, must stay unknown
        assert p.status == "unknown"
        assert s.active  # not ruled out either
        assert any(c["about"] == "CVE-2024-6387" for c in s.contradictions)

    def test_resolve_flag_settles_conflict_to_refuted(self):
        p = Precondition(id="p1", text="banner version", required=True)
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "satisfied", "evidence": ["profile"]}])
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "refuted", "evidence": ["o1"],
                          "resolve": True}])
        assert p.status == "refuted"
        assert "CVE-2024-6387" in s.ruled_out   # required + refuted

    def test_two_independent_refutations_win(self):
        p = Precondition(id="p1", text="service state")
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "satisfied", "evidence": ["profile"]}])
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "refuted", "evidence": ["o1", "o2"]}])
        assert p.status == "refuted"

    def test_default_assumption_yields_to_real_refutation(self):
        p = Precondition(id="p1", text="default config", required=True)
        p.claims["profile:default"] = "satisfied"   # stock-deployment assumption
        s = _state_with(_finding(pcs=[p]))
        s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                          "status": "refuted", "evidence": ["o1"]}])
        assert p.status == "refuted"
        assert "CVE-2024-6387" in s.ruled_out

    def test_contradiction_not_duplicated(self):
        p = Precondition(id="p1", text="banner version")
        s = _state_with(_finding(pcs=[p]))
        for i in range(3):
            s.apply_updates([{"cve": "CVE-2024-6387", "precondition_id": "p1",
                              "status": "satisfied", "evidence": ["a"]},
                             {"cve": "CVE-2024-6387", "precondition_id": "p1",
                              "status": "refuted", "evidence": ["b"]}])
        assert len([c for c in s.contradictions
                    if c["about"] == "CVE-2024-6387"]) == 1


class TestRiskAndDiff:
    def test_risk_delta_accumulates_and_clamps(self):
        f = _finding()
        s = _state_with(f)
        for _ in range(3):
            s.apply_updates([{"cve": "CVE-2024-6387", "risk_delta": -2.0}])
        assert f.risk_adj == -4.0   # clamped at -4

    def test_diff_ranks_moves_enters_exits(self):
        ch = diff_ranks({"A": 1, "B": 2}, {"B": 1, "C": 2},
                        reasons={"B": "obs o1"})
        d = {c["cve"]: c for c in ch}
        assert d["A"]["to_rank"] is None            # exited
        assert d["B"] == {"cve": "B", "from_rank": 2, "to_rank": 1,
                          "reason": "obs o1"}
        assert d["C"]["from_rank"] is None          # entered

    def test_rule_out_carries_evidence(self):
        s = _state_with(_finding())
        s.rule_out("CVE-2024-6387", "all gates refuted",
                   reason_key="precondition_refuted", evidence=["o3"])
        assert s.ruled_out["CVE-2024-6387"]["evidence"] == ["o3"]
        assert "CVE-2024-6387" not in s.active
