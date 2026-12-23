"""Unit tests for shared/satisfied user check handling."""
from __future__ import annotations

from agent import analyzer, prompts


def _decision(cve_id: str, **extra) -> dict:
    base = {
        "cve_id": cve_id,
        "decision": "unknown",
        "preconditions": [
            {"text": "version in range", "category": "version", "status": "satisfied"},
            {"text": "config protected", "category": "config", "status": "unknown"},
        ],
        "checks": [
            {"for": ["version in range"], "category": "version",
             "action": "این دستور را اجرا کن و خروجی را بفرست: apache2 -v"},
            {"for": ["config protected"], "category": "config",
             "action": "فایل httpd.conf را باز کن و بلوک <Directory /> را ببین"},
        ],
    }
    base.update(extra)
    return base


def test_prune_satisfied_checks_removes_version_and_satisfied_target():
    decision = _decision("CVE-2021-41773")
    analyzer._prune_satisfied_checks({"CVE-2021-41773": decision})
    actions = [item["action"] for item in decision["checks"]]
    assert actions == ["فایل httpd.conf را باز کن و بلوک <Directory /> را ببین"]


def test_decisions_digest_includes_checks_and_shared_cves():
    decisions = {
        "CVE-2021-42013": _decision("CVE-2021-42013"),
        "CVE-2021-41773": _decision(
            "CVE-2021-41773",
            checks=[{"for": ["config protected"], "category": "config",
                     "action": "فایل httpd.conf را باز کن و بلوک <Directory /> را ببین",
                     "also_resolves": ["CVE-2021-42013"]}],
        ),
    }
    digest = analyzer._format_decisions_digest(decisions)
    assert "بررسی‌ها:" in digest
    assert "<Directory />" in digest
    assert "CVE-2021-42013" in digest
    assert "هم‌زمان" in digest


def test_full_decisions_for_synthesis_includes_shared_check_metadata():
    decisions = {
        "CVE-2021-41773": _decision(
            "CVE-2021-41773",
            checks=[{"for": ["config protected"], "category": "config",
                     "action": "فایل httpd.conf را باز کن و بلوک <Directory /> را ببین",
                     "also_resolves": ["CVE-2021-42013"]}],
        )
    }
    text = analyzer._format_full_decisions(decisions)
    assert "<Directory />" in text
    assert "هم‌زمان: CVE-2021-42013" in text
    assert "برای: config protected" in text


def test_normalize_next_checks_merges_expected_results_and_unions_cves():
    results = [
        _decision(
            "CVE-2021-41524",
            checks=[{"action": "این دستور را اجرا کن و خروجی را بفرست: apache2ctl -M",
                     "category": "module", "for": ["config protected"],
                     "where": "سرور", "expect_if_true": "http2_module دیده می‌شود",
                     "expect_if_false": "http2_module نیست",
                     "also_resolves": []}],
        ),
        _decision(
            "CVE-2021-41773",
            checks=[{"action": "این دستور را اجرا کن و خروجی را بفرست: apache2ctl -M",
                     "category": "module", "for": ["config protected"],
                     "where": "سرور", "expect_if_true": "cgid_module دیده می‌شود",
                     "expect_if_false": "cgid_module نیست",
                     "also_resolves": []}],
        ),
    ]
    # force both checks through even though their target precondition is unknown
    for decision in results:
        decision["preconditions"][1]["status"] = "unknown"
    checks = analyzer._normalize_next_checks([], results)
    assert len(checks) == 1
    merged = checks[0]
    assert merged["cve"] == "CVE-2021-41524"
    assert merged["also_resolves"] == ["CVE-2021-41773"]
    assert "http2_module" in merged["expect_if_true"]
    assert "cgid_module" in merged["expect_if_true"]


def test_action_key_normalizes_escaped_pipes_and_spaces():
    assert (analyzer._action_key('grep -Rn "Alias\\|Require"  x')
            == analyzer._action_key('grep -Rn "Alias|Require" x'))


def test_prompts_allow_product_knowledge_human_style_checks():
    batch_prompt = prompts.batch_check_prompt()
    assert "دانش معتبر خودت" in batch_prompt
    assert "<Directory />" in batch_prompt
    assert "یک بررسی جدا" in batch_prompt
    assert "پیش‌نیازی از قبل satisfied" in batch_prompt
    synthesis = prompts.synthesis_prompt()
    assert "دانش معتبر خودت" in synthesis
    assert "<Directory />" in synthesis
