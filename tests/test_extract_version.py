"""Unit tests for the extract_version fallback tool (text-extracted version ranges)."""
from __future__ import annotations

from agent import analyzer, search, version_hint
from tools import common, extract_version, policy

_DESC = ("A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. "
         "This issue only affects Apache 2.4.49 and not earlier versions.")
_QUOTE = "This issue only affects Apache 2.4.49 and not earlier versions."


def _hit(cve_id: str = "CVE-2021-41773", **extra) -> search.CveHit:
    base = dict(
        cve_id=cve_id,
        title="Apache path traversal",
        description=_DESC,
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
        sources=[{"source": "nvd", "description": _DESC}],
        basis_source="cve_program",
        version_verdicts=[
            {"source": "cve_program", "verdict": "out_of_range", "detail": "parsed < 2.4", "basis": True},
            {"source": "nvd", "verdict": "in_range", "detail": "2.4.49..2.4.49", "basis": False},
        ],
    )
    base.update(extra)
    return search.CveHit(**base)


def _asset(version: str = "2.4.49") -> dict:
    return {"product": "Apache HTTP Server", "product_key": "httpd",
            "version": version, "version_evidence": "strong"}


def _raw(**overrides) -> dict:
    base = {
        "found": True,
        "quote": _QUOTE,
        "source": "nvd",
        "ranges": [{"start": "2.4.49", "start_inclusive": True,
                    "end": "2.4.49", "end_inclusive": True}],
        "confidence": "high",
    }
    base.update(overrides)
    return base


def test_parse_accepts_exact_quote_and_single_version_range():
    parsed = analyzer.parse_extracted_version(_hit(), _asset("2.4.49"), _raw())
    assert parsed["ok"] is True
    assert parsed["verdict"] == "in_range"
    assert parsed["quote"] == _QUOTE
    assert parsed["source"] == "nvd"


def test_parse_rejects_fabricated_quote():
    parsed = analyzer.parse_extracted_version(
        _hit(), _asset(), _raw(quote="Only Apache 2.4.49 is vulnerable to this issue."))
    assert parsed["ok"] is False
    assert "نقل‌قول" in parsed["reason"]


def test_parse_rejects_low_confidence():
    parsed = analyzer.parse_extracted_version(_hit(), _asset(), _raw(confidence="low"))
    assert parsed["ok"] is False
    assert parsed.get("low_confidence") is True


def test_parse_out_of_range_for_other_version():
    parsed = analyzer.parse_extracted_version(_hit(), _asset("2.4.48"), _raw())
    assert parsed["ok"] is True
    assert parsed["verdict"] == "out_of_range"


def test_compare_prefers_validated_extracted_in_range_on_conflict():
    hit = _hit(extracted_version={
        "verdict": "in_range",
        "quote": _QUOTE,
        "source": "nvd",
        "ranges": [{"version_start": "2.4.49", "version_start_inclusive": True,
                    "version_end": "2.4.49", "version_end_inclusive": True}],
    })
    comparison = version_hint.compare(_asset("2.4.49"), analyzer._hit_for_compare(hit))
    assert comparison.verdict == "in_range"
    assert "استخراج اعتبارسنجی‌شده" in comparison.detail


def test_apply_extracted_version_flips_ruled_out_to_unknown():
    hit = _hit()
    cve_id = hit.cve_id
    decision = {
        "cve_id": cve_id,
        "decision": "ruled_out",
        "decision_label": "رد شده",
        "ruled_out_reason_key": "version_out_of_range",
        "reason": "old reason",
        "version_hint": "out_of_range",
        "basis_source": "cve_program",
        "preconditions": [{"text": "version in range", "category": "version",
                           "status": "refuted", "evidence": []}],
        "conflicts": [],
    }
    state = {
        "asset": _asset(),
        "hits": [hit],
        "hits_by_cve": {cve_id: hit},
        "decisions": {cve_id: decision},
        "extracted_versions": [],
        "conflicts_reviewed": {cve_id},
        "finalized": True,
    }
    parsed = analyzer.parse_extracted_version(hit, state["asset"], _raw())
    assert parsed["ok"] is True
    applied = analyzer.apply_extracted_version(state, hit, parsed)
    assert applied["changed"] is True
    assert applied["rescued"] is True
    assert decision["decision"] == "unknown"
    assert decision["ruled_out_reason_key"] is None
    assert decision["version_hint"] == "in_range"
    version_pre = next(item for item in decision["preconditions"]
                       if item["category"] == "version")
    assert version_pre["status"] == "satisfied"
    assert any("نقل‌قول" in str(item.get("explanation") or "")
               for item in decision["conflicts"])
    assert cve_id not in state["conflicts_reviewed"]
    assert state["finalized"] is False
    assert state["extracted_versions"][0]["verdict"] == "in_range"


def test_policy_picks_extract_version_and_respects_cap():
    state = policy.new_state("s1", 1)
    state.update({
        "baseline_done": True,
        "asset": {"product": "Apache HTTP Server"},
        "search_done": True,
        "hits": [_hit()],
        "hits_by_cve": {"CVE-2021-41773": _hit()},
        "pending_extract_versions": [{"cve_id": "CVE-2021-41773", "reason": "conflict"}],
    })
    assert policy.decide_next(state) == "extract_version"
    state["extracted_versions"] = [{"cve_id": f"CVE-2024-{i:04d}"} for i in range(15)]
    assert policy.decide_next(state) != "extract_version"


def test_queue_extract_versions_dedupes():
    hit = _hit()
    state = {"hits_by_cve": {hit.cve_id: hit}, "decisions": {},
             "pending_extract_versions": [], "extracted_versions": []}
    queued = analyzer.queue_extract_versions(
        state, [hit.cve_id, {"cve_id": hit.cve_id, "reason": "dup"},
                {"cve_id": "CVE-2021-42013", "reason": "text states range"}])
    assert [item["cve_id"] for item in queued] == [hit.cve_id, "CVE-2021-42013"]
    assert analyzer.queue_extract_versions(state, [hit.cve_id]) == []


def test_extract_version_tool_runs_and_emits_decision(monkeypatch):
    hit = _hit()
    cve_id = hit.cve_id
    asset = _asset("2.4.49")
    decision = {
        "cve_id": cve_id,
        "decision": "ruled_out",
        "decision_label": "رد شده",
        "ruled_out_reason_key": "version_out_of_range",
        "reason": "old parser range",
        "version_hint": "out_of_range",
        "basis_source": "cve_program",
        "preconditions": [{"text": "version in range", "category": "version",
                           "status": "refuted", "evidence": []}],
        "conflicts": [],
    }
    state = {
        "asset": asset,
        "hits": [hit],
        "hits_by_cve": {cve_id: hit},
        "decisions": {cve_id: decision},
        "pending_extract_versions": [{"cve_id": cve_id, "reason": "source verdict conflict"}],
        "extracted_versions": [],
        "max_extract_versions": 15,
        "conflicts_reviewed": set(),
        "finalized": True,
        "model_calls": 0,
    }

    def fake_stream(system_prompt, user_prompt, step_title, max_tokens=None):
        assert "only affects Apache 2.4.49" in user_prompt
        yield {"type": "step", "value": step_title}
        return _raw()

    monkeypatch.setattr(analyzer, "_run_json_stream", fake_stream)
    tr = common.Trace()
    events = list(extract_version.run(state, tr))
    assert any(event["type"] == "decisions" and event["value"][0]["cve_id"] == cve_id
               for event in events)
    assert hit.extracted_version["verdict"] == "in_range"
    assert decision["decision"] == "unknown"
    assert decision["version_hint"] == "in_range"
    assert state["pending_extract_versions"] == []
    assert state["finalized"] is False
    assert "extract_version" in tr.tools_used
