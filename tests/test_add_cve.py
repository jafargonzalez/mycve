"""Unit tests for the add_cve tool: model-requested referenced CVEs."""
from __future__ import annotations

from agent import analyzer, search
from tools import add_cve, common, policy


def _hit(cve_id: str = "CVE-2021-41773", **extra) -> search.CveHit:
    base = dict(
        cve_id=cve_id,
        title="Apache path traversal",
        description="Test description",
        source_name="nvd",
        source_url="https://nvd.nist.gov/vuln/detail/" + cve_id,
        severity="HIGH",
        cvss_score=7.5,
        kev=False,
        product_key="httpd",
        record_id=cve_id + "::nvd::1",
        chunk_id="httpd:" + cve_id,
        affected_ranges=[],
        unaffected_ranges=[],
        fixed=[],
    )
    base.update(extra)
    return search.CveHit(**base)


def test_referenced_cves_extracts_other_ids_only():
    hit = _hit(
        "CVE-2021-42013",
        description=("It was found that the fix for CVE-2021-41773 was incomplete. "
                     "See also CVE-2021-42013 and CVE-2021-40438."),
    )
    refs = analyzer._referenced_cves(hit)
    assert "CVE-2021-41773" in refs
    assert "CVE-2021-40438" in refs
    assert "CVE-2021-42013" not in refs


def test_normalize_add_cves_filters_and_dedupes():
    raw = [
        "CVE-2021-41773",
        {"cve_id": "CVE-2021-41773", "evidence": "dup"},
        {"cve_id": "CVE-2021-40438", "referenced_by": "cve-2021-42013",
         "evidence": "  short   quote "},
        {"cve_id": "not-a-cve"},
        "CVE-2021-42013",
    ]
    parsed = analyzer.normalize_add_cves(
        raw, existing_ids={"CVE-2021-42013"}, source_cve="CVE-2021-42013")
    assert [item["cve_id"] for item in parsed] == ["CVE-2021-41773", "CVE-2021-40438"]
    assert parsed[1]["referenced_by"] == "CVE-2021-42013"
    assert parsed[1]["evidence"] == "short quote"


def test_queue_add_cves_skips_existing_and_pending():
    state = {
        "hits_by_cve": {"CVE-2021-42013": _hit("CVE-2021-42013")},
        "decisions": {},
        "pending_add_cves": [],
    }
    queued = analyzer.queue_add_cves(state, [
        {"cve_id": "CVE-2021-42013"},
        {"cve_id": "CVE-2021-41773", "evidence": "fix for CVE-2021-41773 was incomplete"},
    ])
    assert [item["cve_id"] for item in queued] == ["CVE-2021-41773"]
    again = analyzer.queue_add_cves(state, ["CVE-2021-41773"])
    assert again == []
    assert len(state["pending_add_cves"]) == 1


def test_decide_next_picks_add_cve_before_analyze():
    state = policy.new_state("s1", 1)
    state.update({
        "baseline_done": True,
        "asset": {"product": "Apache HTTP Server"},
        "search_done": True,
        "hits": [_hit("CVE-2021-42013")],
        "hits_by_cve": {"CVE-2021-42013": _hit("CVE-2021-42013")},
        "pending_add_cves": [{"cve_id": "CVE-2021-41773", "referenced_by": "CVE-2021-42013"}],
    })
    assert policy.decide_next(state) == "add_cve"


def test_add_cve_tool_adds_hit_and_emits_event(monkeypatch):
    hit = _hit("CVE-2021-41773")
    monkeypatch.setattr(add_cve.search, "get_cve", lambda cve_id, asset=None: hit)
    state = {
        "asset": {"product_key": "httpd"},
        "hits": [],
        "hits_by_cve": {},
        "pending_add_cves": [{
            "cve_id": "CVE-2021-41773",
            "referenced_by": "CVE-2021-42013",
            "evidence": "fix for CVE-2021-41773 was incomplete",
        }],
        "added_cves": [],
        "max_added_cves": 15,
        "finalized": True,
    }
    tr = common.Trace()
    events = list(add_cve.run(state, tr))
    assert any(event["type"] == "hits_added" for event in events)
    assert state["hits"] == [hit]
    assert state["hits_by_cve"]["CVE-2021-41773"] is hit
    assert hit.referenced_by == "CVE-2021-42013"
    assert "CVE-2021-41773" in hit.reference_evidence
    assert state["pending_add_cves"] == []
    assert state["finalized"] is False
    assert "add_cve" in tr.tools_used
